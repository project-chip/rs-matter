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

//! The peer gets the status that a handler fails with, whichever it is.

use rs_matter::dm::{
    AsyncHandler, DmError, InvokeContext, InvokeReply, MatchContext, Metadata, Node, ReadContext,
    ReadReply, WriteContext,
};
use rs_matter::im::{
    AttrDataTag, AttrPath, AttrResp, CmdDataTag, CmdResp, GenericPath, ImClient, ImStatusCode,
    ImStatusErrorCode,
};
use rs_matter::tlv::{TLVTag, TLVWrite};
use rs_matter::utils::futures::{block_on, select, Either};
use rs_matter::utils::timers::{Duration, Timer};

use crate::common::e2e::im::echo_cluster::{self, AttributesDiscriminants, Commands};
use crate::common::e2e::new_default_runner;
use crate::common::{init_env_logger, run_device_controller};

/// Fails each operation with its own status.
struct Failing<H>(H);

const READ: ImStatusErrorCode = ImStatusErrorCode::Timeout;
const WRITE: ImStatusErrorCode = ImStatusErrorCode::AccessRestricted;
const INVOKE: ImStatusErrorCode = ImStatusErrorCode::TermsAndConditionsChanged;

impl<H: AsyncHandler> AsyncHandler for Failing<H> {
    async fn read(&self, _ctx: impl ReadContext, _reply: impl ReadReply) -> Result<(), DmError> {
        Err(READ.into())
    }

    async fn write(&self, _ctx: impl WriteContext) -> Result<(), DmError> {
        Err(WRITE.into())
    }

    async fn invoke(
        &self,
        _ctx: impl InvokeContext,
        _reply: impl InvokeReply,
    ) -> Result<(), DmError> {
        Err(INVOKE.into())
    }

    fn bump_dataver(&self, ctx: impl MatchContext) {
        self.0.bump_dataver(ctx)
    }
}

impl<H: Metadata> Metadata for Failing<H> {
    fn access<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Node<'_>) -> R,
    {
        self.0.access(f)
    }
}

#[test]
fn handler_status_reaches_the_peer() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();

    let handler = Failing(im.handler());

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
        assert_eq!(status.status.status, ImStatusCode::from(READ));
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
        assert_eq!(status.status.status, ImStatusCode::from(WRITE));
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
        assert_eq!(status.status.status, ImStatusCode::from(INVOKE));
        chunk.complete().await?;

        Ok(())
    });

    match block_on(select(test, Timer::after(Duration::from_secs(15)))) {
        Either::First(result) => result.unwrap(),
        Either::Second(()) => panic!("Timed out"),
    }
}
