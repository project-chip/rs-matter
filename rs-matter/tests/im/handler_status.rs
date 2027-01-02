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

//! The peer gets the status that a handler fails with, whichever it is. A status of the cluster
//! comes together with `FAILURE`, and the client returns it as its error.

use core::num::NonZeroU8;

use rs_matter::dm::clusters::decl::{administrator_commissioning, push_av_stream_transport};
use rs_matter::dm::{
    AsyncHandler, DmError, DmErrorCode, InvokeContext, InvokeReply, MatchContext, Metadata, Node,
    ReadContext, ReadReply, WriteContext,
};
use rs_matter::im::{
    invoke_cmd, read_attr, write_attr, AttrDataTag, AttrPath, AttrResp, CmdDataTag, CmdResp,
    GenericPath, ImClient, ImClientErrorCode, ImStatusCode, ImStatusErrorCode, Status,
};
use rs_matter::tlv::{TLVTag, TLVWrite};
use rs_matter::utils::futures::{block_on, select, Either};
use rs_matter::utils::timers::{Duration, Timer};

use crate::common::e2e::im::echo_cluster::{self, AttributesDiscriminants, Commands};
use crate::common::e2e::new_default_runner;
use crate::common::{init_env_logger, run_device_controller};

/// Fails each operation with its own error.
struct Failing<H> {
    handler: H,
    read: DmErrorCode,
    write: DmErrorCode,
    invoke: DmErrorCode,
}

impl<H: AsyncHandler> AsyncHandler for Failing<H> {
    async fn read(&self, _ctx: impl ReadContext, _reply: impl ReadReply) -> Result<(), DmError> {
        Err(self.read.into())
    }

    async fn write(&self, _ctx: impl WriteContext) -> Result<(), DmError> {
        Err(self.write.into())
    }

    async fn invoke(
        &self,
        _ctx: impl InvokeContext,
        _reply: impl InvokeReply,
    ) -> Result<(), DmError> {
        Err(self.invoke.into())
    }

    fn bump_dataver(&self, ctx: impl MatchContext) {
        self.handler.bump_dataver(ctx)
    }
}

impl<H: Metadata> Metadata for Failing<H> {
    fn access<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Node<'_>) -> R,
    {
        self.handler.access(f)
    }
}

#[test]
fn handler_status_reaches_the_peer() {
    check(
        [
            ImStatusErrorCode::Timeout.into(),
            ImStatusErrorCode::AccessRestricted.into(),
            ImStatusErrorCode::TermsAndConditionsChanged.into(),
        ],
        [
            ImStatusErrorCode::Timeout.into(),
            ImStatusErrorCode::AccessRestricted.into(),
            ImStatusErrorCode::TermsAndConditionsChanged.into(),
        ],
    );
}

#[test]
fn cluster_status_reaches_the_peer() {
    let failure =
        |status: u8| Status::new(ImStatusErrorCode::Failure.into(), NonZeroU8::new(status));

    check(
        [
            administrator_commissioning::StatusCode::Busy.into(),
            push_av_stream_transport::StatusCodeEnum::InvalidURL.into(),
            push_av_stream_transport::StatusCodeEnum::DuplicateStreamValues.into(),
        ],
        [failure(0x02), failure(0x04), failure(0x0D)],
    );
}

/// Check the statuses that the peer gets when a read, a write and an invoke fail with `errors`.
fn check(errors: [DmErrorCode; 3], statuses: [Status; 3]) {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();

    let [read, write, invoke] = errors;
    let handler = Failing {
        handler: im.handler(),
        read,
        write,
        invoke,
    };

    let test = run_device_controller(im.run(&handler), async {
        let path = AttrPath::from_gp(&GenericPath::new(
            Some(0),
            Some(echo_cluster::ID),
            Some(AttributesDiscriminants::Att1 as u32),
        ));

        let chunk = im
            .initiate_exchange()
            .await?
            .read_with(|b| {
                b.attr_requests_from(core::slice::from_ref(&path))?
                    .fabric_filtered(false)?
                    .end()
            })
            .await?;
        let report = chunk
            .response()?
            .attr_reports
            .unwrap()
            .iter()
            .next()
            .unwrap()?;
        let AttrResp::Status(status) = report else {
            panic!("Unexpected data");
        };
        assert_eq!(status.status, statuses[0]);
        chunk.complete().await?;

        let handle = im
            .initiate_exchange()
            .await?
            .write_with(None, |b| {
                b.write_requests()?
                    .push()?
                    .path(
                        0,
                        echo_cluster::ID,
                        AttributesDiscriminants::AttWrite as u32,
                    )?
                    .data(|w| w.u16(&TLVTag::Context(AttrDataTag::Data as u8), 5))?
                    .end()?
                    .end()?
                    .end()
            })
            .await?;
        let status = handle.response()?.write_responses.iter().next().unwrap()?;
        assert_eq!(status.status, statuses[1]);
        drop(handle);

        let chunk = im
            .initiate_exchange()
            .await?
            .invoke_with(None, |b| {
                b.suppress_response(false)?
                    .timed_request(false)?
                    .invoke_requests()?
                    .push()?
                    .path(0, echo_cluster::ID, Commands::EchoReq as u32)?
                    .data(|w| w.u8(&TLVTag::Context(CmdDataTag::Data as u8), 5))?
                    .end()?
                    .end()?
                    .end()
            })
            .await?;
        let response = chunk.response()?.unwrap().invoke_responses.unwrap();
        let CmdResp::Status(status) = response.iter().next().unwrap()? else {
            panic!("Unexpected data");
        };
        assert_eq!(status.status, statuses[2]);
        chunk.complete().await?;

        // The same three, with the methods that return the status as an error
        let read = read_attr::<_, _, u16>(im.initiate_exchange().await?, |b| {
            b.attr_requests_from(core::slice::from_ref(&path))?
                .fabric_filtered(false)?
                .end()
        })
        .await;
        assert_error(read.unwrap_err().code(), statuses[0]);

        let write = write_attr(im.initiate_exchange().await?, None, |b| {
            b.write_requests()?
                .push()?
                .path(
                    0,
                    echo_cluster::ID,
                    AttributesDiscriminants::AttWrite as u32,
                )?
                .data(|w| w.u16(&TLVTag::Context(AttrDataTag::Data as u8), 5))?
                .end()?
                .end()?
                .end()
        })
        .await;
        assert_error(write.unwrap_err().code(), statuses[1]);

        let invoke = invoke_cmd(im.initiate_exchange().await?, None, |b| {
            b.suppress_response(false)?
                .timed_request(false)?
                .invoke_requests()?
                .push()?
                .path(0, echo_cluster::ID, Commands::EchoReq as u32)?
                .data(|w| w.u8(&TLVTag::Context(CmdDataTag::Data as u8), 5))?
                .end()?
                .end()?
                .end()
        })
        .await;
        assert_error(invoke.unwrap_err().code(), statuses[2]);

        Ok(())
    });

    match block_on(select(test, Timer::after(Duration::from_secs(15)))) {
        Either::First(result) => result.unwrap(),
        Either::Second(()) => panic!("Timed out"),
    }
}

/// Check that the error of the client is the status of the cluster if there is one, and the
/// other status if not.
fn assert_error(code: ImClientErrorCode, status: Status) {
    assert_eq!(code.cluster_status(), status.cluster_status);

    if status.cluster_status.is_none() {
        let ImClientErrorCode::Status(code) = code else {
            panic!("Unexpected {code:?}");
        };
        assert_eq!(ImStatusCode::Error(code), status.status);
    }
}
