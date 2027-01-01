/*
 *
 *    Copyright (c) 2027 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

//! A session can go away while a handler uses it. That must end the request that
//! came over it, and nothing else: the node goes on serving its other peers.

use std::sync::Mutex;

use rs_matter::crypto::Crypto;
use rs_matter::dm::{
    AsyncHandler, DmError, EndptId, HandlerContext, InvokeContext, InvokeReply, LifecycleOp,
    MatchContext, Metadata, Node, OperationContext, ReadContext, ReadReply, WriteContext,
};
use rs_matter::error::Error;
use rs_matter::im::{AttrDataTag, AttrPath, CmdDataTag, GenericPath, ImClient};
use rs_matter::tlv::{TLVTag, TLVWrite};
use rs_matter::utils::futures::{block_on, select, Either};
use rs_matter::utils::timers::{Duration, Timer};
use rs_matter::{Matter, Transaction};

use crate::common::e2e::im::echo_cluster::{self, AttributesDiscriminants, Commands};
use crate::common::e2e::{new_default_runner, E2eRunner};
use crate::common::{init_env_logger, run_device_controller};

/// The endpoints with an Echo cluster. Each request has a path for both.
const ENDPOINTS: [EndptId; 2] = [0, 1];

/// Uses the session of every operation on the Echo clusters, as a real handler does,
/// and forwards the operation. The session of the first operation goes away first.
struct SessionGone<'a, H> {
    matter: &'a Matter<'a>,
    handler: H,
    /// The endpoints of the operations so far
    calls: Mutex<Vec<EndptId>>,
}

impl<H> SessionGone<'_, H> {
    fn calls(&self) -> Vec<EndptId> {
        self.calls.lock().unwrap().clone()
    }

    fn use_session(&self, ctx: impl OperationContext, endpoint: EndptId) -> Result<(), DmError> {
        let mut calls = self.calls.lock().unwrap();

        calls.push(endpoint);

        if calls.len() == 1 {
            self.matter
                .with_state(|state| state.sessions.remove_where(|_| true));
        }

        ctx.transaction_id().peer_node_id(self.matter)?;

        Ok(())
    }
}

impl<H: AsyncHandler> AsyncHandler for SessionGone<'_, H> {
    async fn read(&self, ctx: impl ReadContext, reply: impl ReadReply) -> Result<(), DmError> {
        self.use_session(&ctx, ctx.attr().endpoint_id)?;
        self.handler.read(ctx, reply).await
    }

    async fn write(&self, ctx: impl WriteContext) -> Result<(), DmError> {
        self.use_session(&ctx, ctx.attr().endpoint_id)?;
        self.handler.write(ctx).await
    }

    async fn invoke(
        &self,
        ctx: impl InvokeContext,
        reply: impl InvokeReply,
    ) -> Result<(), DmError> {
        self.use_session(&ctx, ctx.cmd().endpoint_id)?;
        self.handler.invoke(ctx, reply).await
    }

    fn bump_dataver(&self, ctx: impl MatchContext) {
        self.handler.bump_dataver(ctx)
    }

    fn lifecycle(&self, ctx: impl HandlerContext, op: LifecycleOp) -> Result<(), DmError> {
        self.handler.lifecycle(ctx, op)
    }
}

impl<H: Metadata> Metadata for SessionGone<'_, H> {
    fn access<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Node<'_>) -> R,
    {
        self.handler.access(f)
    }
}

#[derive(Clone, Copy)]
enum Request {
    Read,
    Write,
    Invoke,
}

impl Request {
    /// Send the request, and return the number of answers.
    async fn send(self, im: &E2eRunner<impl Crypto>) -> Result<usize, Error> {
        match self {
            Self::Read => read(im).await,
            Self::Write => write(im).await,
            Self::Invoke => invoke(im).await,
        }
    }
}

/// Read an attribute of both endpoints.
async fn read(im: &E2eRunner<impl Crypto>) -> Result<usize, Error> {
    let paths = ENDPOINTS.map(|endpoint| {
        AttrPath::from_gp(&GenericPath::new(
            Some(endpoint),
            Some(echo_cluster::ID),
            Some(AttributesDiscriminants::Att1 as u32),
        ))
    });

    let chunk = im
        .initiate_exchange()
        .await?
        .read_with(|b| b.attr_requests_from(&paths)?.fabric_filtered(false)?.end())
        .await?;

    let answers = chunk.response()?.attr_reports.unwrap().iter().count();

    assert!(chunk.complete().await?.is_none());

    Ok(answers)
}

/// Write an attribute of both endpoints.
async fn write(im: &E2eRunner<impl Crypto>) -> Result<usize, Error> {
    let handle = im
        .initiate_exchange()
        .await?
        .write_with(None, |b| {
            let mut entries = b.write_requests()?;

            for endpoint in ENDPOINTS {
                entries = entries
                    .push()?
                    .path(
                        endpoint,
                        echo_cluster::ID,
                        AttributesDiscriminants::AttWrite as u32,
                    )?
                    .data(|w| w.u16(&TLVTag::Context(AttrDataTag::Data as u8), 5))?
                    .end()?;
            }

            entries.end()?.end()
        })
        .await?;

    let answers = handle.response()?.write_responses.iter().count();

    Ok(answers)
}

/// Invoke a command of both endpoints.
async fn invoke(im: &E2eRunner<impl Crypto>) -> Result<usize, Error> {
    let chunk = im
        .initiate_exchange()
        .await?
        .invoke_with(None, |b| {
            let mut entries = b
                .suppress_response(false)?
                .timed_request(false)?
                .invoke_requests()?;

            for (command_ref, endpoint) in ENDPOINTS.into_iter().enumerate() {
                entries = entries
                    .push()?
                    .path(endpoint, echo_cluster::ID, Commands::EchoReq as u32)?
                    .data(|w| w.u8(&TLVTag::Context(CmdDataTag::Data as u8), 5))?
                    .command_ref(command_ref as u16)?
                    .end()?;
            }

            entries.end()?.end()
        })
        .await?;

    let answers = chunk
        .response()?
        .unwrap()
        .invoke_responses
        .unwrap()
        .iter()
        .count();

    assert!(chunk.complete().await?.is_none());

    Ok(answers)
}

/// The request ends with its first path, and a new session is served as usual.
fn session_gone(request: Request) {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();

    let handler = SessionGone {
        matter: &im.matter,
        handler: im.handler(),
        calls: Mutex::new(Vec::new()),
    };

    let test = run_device_controller(im.run(&handler), async {
        let called = async {
            while handler.calls().is_empty() {
                futures_lite::future::yield_now().await;
            }
        };

        // Nobody answers this one
        match select(request.send(&im), called).await {
            Either::First(result) => panic!("Unexpected response: {result:?}"),
            Either::Second(()) => (),
        }

        im.reconnect()?;

        assert_eq!(request.send(&im).await?, ENDPOINTS.len());

        // Just the first path of the first request, and both paths of the second
        assert_eq!(handler.calls(), [0, 0, 1]);

        Ok(())
    });

    match block_on(select(test, Timer::after(Duration::from_secs(15)))) {
        Either::First(result) => result.unwrap(),
        Either::Second(()) => panic!("Timed out"),
    }
}

#[test]
fn session_gone_ends_read() {
    session_gone(Request::Read);
}

#[test]
fn session_gone_ends_write() {
    session_gone(Request::Write);
}

#[test]
fn session_gone_ends_invoke() {
    session_gone(Request::Invoke);
}
