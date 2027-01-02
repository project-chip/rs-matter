/*
 *
 *    Copyright (c) 2026-2027 Project CHIP Authors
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

use core::num::NonZeroU8;

use rs_matter::dm::clusters::adm_comm::{self, CommandId, StatusCode};
use rs_matter::dm::clusters::decl::administrator_commissioning::AdministratorCommissioningCmdRequests as _;
use rs_matter::im::{
    invoke_cmd, CmdPath, CmdStatus, ImStatusCode, ImStatusErrorCode, StatusResp, TimedReq,
};
use rs_matter::tlv::ToTLV;
use rs_matter::transport::session::SessionMode;
use rs_matter::utils::futures::{block_on, select, Coalesce};

use crate::common::e2e::im::commands::{TestCmdData, TestCmdResp};
use crate::common::e2e::im::{ReplyProcessor, TestInvReq, TestInvResp};
use crate::common::e2e::new_default_runner;
use crate::common::e2e::test::E2eTest;
use crate::common::e2e::tlv::TLVTest;
use crate::common::init_env_logger;

/// TLV mirror of `OpenBasicCommissioningWindowRequest`.
#[derive(Debug, Clone, PartialEq, ToTLV)]
struct TestOpenBasicWindowReq {
    commissioning_timeout: u16,
}

/// While a fail-safe is armed, another commissioner is likely about to
/// commission the node, so no commissioning window opens.
#[test]
fn no_window_opens_while_the_failsafe_is_armed() {
    init_env_logger();

    let path = CmdPath::new(
        Some(0),
        Some(adm_comm::FULL_CLUSTER.id),
        Some(CommandId::OpenBasicCommissioningWindow as u32),
    );
    let req = TestOpenBasicWindowReq {
        commissioning_timeout: 180,
    };
    let input = &[TestCmdData::new(path.clone(), &req)];
    let expected = &[TestCmdResp::Status(CmdStatus::new(
        path,
        ImStatusErrorCode::Failure.into(),
        NonZeroU8::new(StatusCode::Busy as u8),
        None,
    ))];

    let im = new_default_runner();
    let handler = im.handler();
    im.add_default_acl();

    im.matter.with_state(|state| {
        let case = SessionMode::Case {
            fab_idx: NonZeroU8::new(1).unwrap(),
            cat_ids: Default::default(),
        };

        state.failsafe.arm(60, 0, &case, false).unwrap();
    });

    im.test_all(
        &handler,
        [
            &TLVTest {
                delay_ms: None,
                ..TLVTest::timed(
                    TimedReq::new(2000),
                    StatusResp {
                        status: ImStatusCode::Success,
                        ..Default::default()
                    },
                    ReplyProcessor::none,
                )
            } as &dyn E2eTest,
            &TLVTest::invoke(
                TestInvReq {
                    timed_request: Some(true),
                    ..TestInvReq::reqs(input)
                },
                TestInvResp::resp(expected),
                ReplyProcessor::none,
            ),
        ],
    );

    assert!(!im.matter.comm_window_state().is_open());
}

/// A commissioner that closes a window which is closed already can tell this from any other
/// failure, by the status of the cluster.
#[test]
fn closing_a_closed_window_is_window_not_open() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();
    let handler = im.handler();

    block_on(
        select(im.run(handler), async {
            let exchange = im.initiate_exchange().await?;
            let err = invoke_cmd(exchange, Some(2000), |msg| {
                msg.suppress_response(false)?
                    .timed_request(true)?
                    .invoke_requests()?
                    .administrator_commissioning_inv()
                    .revoke_commissioning(0)?
                    .end()?
                    .end()
            })
            .await
            .expect_err("no window is open");

            assert_eq!(
                err.code()
                    .cluster_status()
                    .and_then(StatusCode::from_cluster_status),
                Some(StatusCode::WindowNotOpen)
            );

            Ok(())
        })
        .coalesce(),
    )
    .unwrap()
}
