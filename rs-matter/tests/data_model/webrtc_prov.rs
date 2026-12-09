/*
 *
 *    Copyright (c) 2026 Project CHIP Authors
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

//! Tests for the WebRTC Transport Provider cluster handler.

use rs_matter::crypto::Crypto;
use rs_matter::dm::clusters::app::webrtc_prov::{
    AnswerOutcome, OfferParams, OutboundWork, SolicitOutcome, WebRtcError, WebRtcHooks,
    WebRtcProvHandler, WebRtcTransportProviderClient as _,
};
use rs_matter::dm::clusters::decl::globals::{
    ICECandidateStruct, StreamUsageEnum, WebRTCEndReasonEnum,
};
use rs_matter::dm::clusters::decl::web_rtc_transport_requestor::{self as requestor, EndRequest};
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _, DescHandler};
use rs_matter::dm::devices::{DEV_TYPE_CAMERA, DEV_TYPE_ROOT_NODE};
use rs_matter::dm::{
    Async, ChainedHandler, Cluster, DataModel, Dataver, EmptyHandler, Endpoint, Node,
};
use rs_matter::error::Error;
use rs_matter::im::{CmdPath, CmdStatus, ImStatusCode, InvReq, OpCode, PROTO_ID_INTERACTION_MODEL};
use rs_matter::tlv::{FromTLV, Nullable, TLVArray, TLVElement, TLVTag};
use rs_matter::transport::exchange::{Exchange, MessageMeta};
use rs_matter::utils::futures::{block_on, select, Coalesce};
use rs_matter::utils::sync::Signal;
use rs_matter::Matter;

use crate::common::e2e::im::commands::TestCmdResp;
use crate::common::e2e::im::TestInvResp;
use crate::common::e2e::tlv::TestToTLV;
use crate::common::e2e::{new_default_tcp_runner, E2eRunner};
use crate::common::init_env_logger;

/// The endpoint of the camera.
const EP: u16 = 1;

/// The endpoint of the controller's WebRTC Transport Requestor.
const PEER_EP: u16 = 2;

type WebRtc<'a> = WebRtcProvHandler<'a, &'a EndingHooks, 3, 64, 64, 64, 1>;

const CLUSTERS_EP0: &[Cluster<'static>] = &[DescHandler::CLUSTER];
const CLUSTERS_EP1: &[Cluster<'static>] = &[DescHandler::CLUSTER, WebRtc::<'static>::CLUSTER];

const NODE: Node<'static> = Node {
    endpoints: &[
        Endpoint::new(0, &[DEV_TYPE_ROOT_NODE], CLUSTERS_EP0),
        Endpoint::new(EP, &[DEV_TYPE_CAMERA], CLUSTERS_EP1),
    ],
};

/// A camera that ends every session it is asked for.
struct EndingHooks {
    /// The session to end.
    solicited: Signal<Option<u16>>,
}

impl WebRtcHooks for EndingHooks {
    async fn on_solicit_offer(
        &self,
        session_id: u16,
        _params: &OfferParams,
    ) -> Result<SolicitOutcome, WebRtcError> {
        self.solicited.signal(session_id);

        Ok(SolicitOutcome {
            deferred: true,
            video_stream_id: None,
            audio_stream_id: None,
        })
    }

    async fn on_offer(
        &self,
        _session_id: u16,
        _sdp: &str,
        _params: &OfferParams,
    ) -> Result<AnswerOutcome, WebRtcError> {
        Err(WebRtcError::InvalidInState)
    }

    async fn on_answer(&self, _session_id: u16, _sdp: &str) -> Result<(), WebRtcError> {
        Err(WebRtcError::InvalidInState)
    }

    async fn on_ice_candidates(
        &self,
        _session_id: u16,
        _candidates: &TLVArray<'_, ICECandidateStruct<'_>>,
    ) -> Result<(), WebRtcError> {
        Err(WebRtcError::InvalidInState)
    }

    async fn on_end_session(
        &self,
        _session_id: u16,
        _reason: WebRTCEndReasonEnum,
    ) -> Result<(), WebRtcError> {
        Ok(())
    }

    async fn next_outbound(&self) -> OutboundWork {
        OutboundWork::End {
            session_id: self.solicited.wait_signalled().await,
            reason: WebRTCEndReasonEnum::LowPower,
        }
    }
}

fn data_model<'a>(matter: &'a Matter<'a>, hooks: &'a EndingHooks) -> impl DataModel + 'a {
    (
        NODE,
        ChainedHandler::new(
            |e, c| e == 0 && c == DescHandler::CLUSTER.id,
            Async(DescHandler::new(Dataver::new(1)).adapt()),
            ChainedHandler::new(
                |e, c| e == EP && c == DescHandler::CLUSTER.id,
                Async(desc::HandlerAdaptor(DescHandler::new(Dataver::new(2)))),
                ChainedHandler::new(
                    |e, c| e == EP && c == WebRtc::CLUSTER.id,
                    WebRtc::new(Dataver::new(3), matter, EP, hooks).adapt(),
                    EmptyHandler,
                ),
            ),
        ),
    )
}

/// A session the camera ends with `OutboundWork::End` leaves `CurrentSessions`
/// even if the controller never sends `EndSession`.
#[test]
fn camera_end_frees_session() {
    init_env_logger();

    // The WebRTC commands need a session that carries large messages
    let runner = new_default_tcp_runner();
    runner.add_default_acl();

    let hooks = EndingHooks {
        solicited: Signal::new(None),
    };
    let dm = data_model(&runner.matter, &hooks);

    block_on(
        select(runner.run(&dm), async {
            let session_id = solicit_offer(&runner).await?;

            assert_eq!(accept_end(&runner).await?, session_id);
            assert_eq!(current_sessions(&runner).await?, 0);

            Ok(())
        })
        .coalesce(),
    )
    .unwrap();
}

/// Invoke `SolicitOffer` and return the ID of the new session.
async fn solicit_offer(runner: &E2eRunner<impl Crypto>) -> Result<u16, Error> {
    let handle = runner
        .initiate_exchange()
        .await?
        .web_rtc_transport_provider()
        .solicit_offer(EP, |req| {
            // TODO: `Ok(..?)` until the `ImClient` build closures return `TlvError`
            Ok(req
                .stream_usage(StreamUsageEnum::LiveView)?
                .originating_endpoint_id(PEER_EP)?
                .video_stream_id(Some(Nullable::none()))?
                .audio_stream_id(None)?
                .ice_servers()?
                .none()
                .ice_transport_policy(None)?
                .metadata_enabled(None)?
                .s_frame_config()?
                .none()
                .video_streams()?
                .none()
                .audio_streams()?
                .none()
                .end()?)
        })
        .await?;

    let session_id = handle.response()?.web_rtc_session_id()?;
    handle.complete().await?;

    Ok(session_id)
}

/// Accept the `End` the camera sends, answer it, and return the ID of the
/// ended session.
async fn accept_end(runner: &E2eRunner<impl Crypto>) -> Result<u16, Error> {
    let path = CmdPath::new(
        Some(PEER_EP),
        Some(requestor::FULL_CLUSTER.id),
        Some(requestor::CommandId::End as _),
    );

    let mut exchange = Exchange::accept(runner.matter_client().transport()).await?;

    let session_id = {
        let rx = exchange.recv().await?;
        assert_eq!(rx.meta().proto_opcode, OpCode::InvokeRequest as u8);

        let req = InvReq::new(TLVElement::new(rx.payload()));
        let cmd = req.inv_requests()?.unwrap().iter().next().unwrap()?;
        assert_eq!(cmd.path, path);

        let end = EndRequest::from_tlv(&cmd.data)?;
        assert_eq!(end.reason()?, WebRTCEndReasonEnum::LowPower);

        end.web_rtc_session_id()?
    };

    let resp = [TestCmdResp::Status(CmdStatus::new(
        path,
        ImStatusCode::Success,
        None,
        None,
    ))];

    exchange
        .send_with(|_, wb| {
            TestInvResp::resp(&resp).test_to_tlv(&TLVTag::Anonymous, wb)?;

            Ok(Some(MessageMeta::new(
                PROTO_ID_INTERACTION_MODEL,
                OpCode::InvokeResponse as _,
                true,
            )))
        })
        .await?;

    Ok(session_id)
}

/// Read `CurrentSessions` and return the number of sessions.
async fn current_sessions(runner: &E2eRunner<impl Crypto>) -> Result<usize, Error> {
    runner
        .initiate_exchange()
        .await?
        .web_rtc_transport_provider()
        .current_sessions_read_with(EP, |sessions| Ok(sessions?.iter().count()))
        .await?
}
