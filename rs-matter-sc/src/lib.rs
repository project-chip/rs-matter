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

//! The Secure Channel protocol: PASE and CASE, as initiator and responder,
//! Check-In and the Message Counter Synchronization Protocol.
#![cfg_attr(not(feature = "std"), no_std)]
#![allow(async_fn_in_trait)]
#![allow(unknown_lints)]
#![allow(clippy::uninlined_format_args)]
#![recursion_limit = "1024"]
// `cargo llvm-cov` sets `coverage_nightly` when it runs on a nightly toolchain;
// the test modules are then excluded from the coverage report
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

use core::future::Future;
use core::mem::MaybeUninit;

use crate::crypto::Crypto;
use crate::dm::AttrChangeNotifier;
use crate::im::IM_REVISION;
use crate::transport::exchange::Exchange;
use crate::transport::{mrp, TransportError};
use crate::utils::init::InitMaybeUninit;
use crate::utils::storage::ReadBuf;
use crate::utils::sync::{MaybeSend, MaybeSendSync};
use case::CaseResponder;
use pase::PaseResponder;

#[cfg(feature = "alloc")]
extern crate alloc;

// This mod MUST go first, so that the others see its macros.
pub(crate) mod fmt;

pub mod busy;
pub mod case;
pub mod checkin;
mod error;
mod host;
mod initiate;
#[cfg(feature = "groups")]
pub mod mcsp;
pub mod pase;

// The dependencies, under the names the code uses for them
use rs_matter_cert as cert;
use rs_matter_crypto as crypto;
use rs_matter_dm_core as dm;
#[cfg(feature = "case-resumption")]
use rs_matter_dm_core::persist;
use rs_matter_node_core::{fabric, failsafe};
use rs_matter_pairing as pairing;
use rs_matter_tlv as tlv;
use rs_matter_transport as transport;
use rs_matter_transport::proto::im;
use rs_matter_utils as utils;

pub use error::{ScError, ScErrorCode};
pub use host::{ScHost, ScState};
pub use initiate::ExchangeInitiator;
pub use rs_matter_transport::proto::sc::*;

#[cfg(feature = "alloc")]
#[macro_export]
macro_rules! alloc {
    ($val:expr) => {
        alloc::boxed::Box::new($val)
    };
}

#[cfg(not(feature = "alloc"))]
#[macro_export]
macro_rules! alloc {
    ($val:expr) => {
        $val
    };
}

/// Send a status report to the peer.
pub async fn complete_with_status(
    exchange: &mut Exchange<'_>,
    status_code: ScStatusCode,
    payload: &[u8],
) -> Result<(), ScError> {
    exchange
        .send_with(|_, wb| sc_write(wb, status_code, payload).map_err(error::no_room))
        .await
}

/// The session parameters this node advertises in the CASE / PASE handshake
/// messages it sends, as initiator or responder.
///
/// Must not be called with the Matter state borrowed, as it reads the ICD
/// advertisement from it.
pub(crate) fn local_session_parameters(matter: &impl ScHost) -> SessionParameters {
    let dev_det = matter.dev_det();
    let icd = matter.icd_advertisement();
    let (supported_transports, max_tcp_message_size) = match matter.transport().tcp_capability() {
        transport::network::tcp::TcpCapability::None => (None, None),
        transport::network::tcp::TcpCapability::ServerOnly(max_size) => {
            (Some(SUPPORTED_TRANSPORTS_TCP_SERVER), Some(max_size))
        }
        transport::network::tcp::TcpCapability::ClientAndServer(max_size) => (
            Some(SUPPORTED_TRANSPORTS_TCP_CLIENT | SUPPORTED_TRANSPORTS_TCP_SERVER),
            Some(max_size),
        ),
    };

    SessionParameters {
        sii: mrp::advertised_sii(dev_det, icd),
        sai: Some(mrp::advertised_sai(dev_det)),
        sat: icd.map(|icd| icd.active_threshold_ms),
        dm_revision: Some(dev_det.data_model_revision),
        im_revision: Some(IM_REVISION as u16),
        spec_version: Some(dev_det.specification_version),
        max_paths_per_invoke: Some(dev_det.max_paths_per_invoke),
        supported_transports,
        max_tcp_message_size,
    }
}

/// An extension point for the [`SecureChannel`] handler, letting a controller
/// react to the Secure Channel messages that the accessory role only drops:
/// incoming Check-In notifications and unsolicited Message Counter Sync
/// responses.
///
/// Both methods default to dropping the message (matching the accessory role),
/// so `()` is a valid no-op handler. A controller overrides the verb(s) it cares
/// about; the handler receives the [`Exchange`] to read the message from.
pub trait AsyncScHandler: MaybeSendSync {
    /// Handle an incoming Check-In message (Secure Channel opcode `CheckIn`).
    fn check_in(
        &self,
        _exchange: Exchange<'_>,
    ) -> impl Future<Output = Result<(), ScError>> + MaybeSend {
        warn!("Check-In: Unexpected Check-In message received; dropping");

        core::future::ready(Ok(()))
    }

    /// Handle an unsolicited Message Counter Sync response
    /// (opcode `MsgCounterSyncResp`).
    fn mcsp_resp(
        &self,
        _exchange: Exchange<'_>,
    ) -> impl Future<Output = Result<(), ScError>> + MaybeSend {
        warn!("MCSP: Unsolicited MsgCounterSyncResp received; dropping");

        core::future::ready(Ok(()))
    }
}

impl AsyncScHandler for () {}

impl<T> AsyncScHandler for &T
where
    T: AsyncScHandler,
{
    async fn check_in(&self, exchange: Exchange<'_>) -> Result<(), ScError> {
        T::check_in(self, exchange).await
    }

    async fn mcsp_resp(&self, exchange: Exchange<'_>) -> Result<(), ScError> {
        T::mcsp_resp(self, exchange).await
    }
}

/// Handle messages related to the Secure Channel
pub struct SecureChannel<'a, M, C, N, H = ()> {
    matter: &'a M,
    crypto: C,
    notify: N,
    handler: H,
}

impl<'a, M: ScHost, C: Crypto, N: AttrChangeNotifier> SecureChannel<'a, M, C, N, ()> {
    #[inline(always)]
    pub const fn new(matter: &'a M, crypto: C, notify: N) -> Self {
        Self {
            matter,
            crypto,
            notify,
            handler: (),
        }
    }
}

impl<'a, M: ScHost, C: Crypto, N: AttrChangeNotifier, H: AsyncScHandler>
    SecureChannel<'a, M, C, N, H>
{
    /// Like [`new`](Self::new) but with a controller-side [`AsyncScHandler`] that
    /// receives incoming Check-In / MCSP-response messages instead of dropping them.
    #[inline(always)]
    pub const fn new_with_handler(matter: &'a M, crypto: C, notify: N, handler: H) -> Self {
        Self {
            matter,
            crypto,
            notify,
            handler,
        }
    }

    pub async fn handle(&self, mut exchange: Exchange<'_>) -> Result<(), ScError> {
        if exchange.rx().is_err() {
            exchange.recv_fetch().await?;
        }

        let meta = exchange.rx()?.meta();
        if meta.proto_id != PROTO_ID_SECURE_CHANNEL {
            Err(ScErrorCode::InvalidMessage)?;
        }

        match meta.opcode()? {
            OpCode::PBKDFParamRequest => {
                let mut pase = MaybeUninit::uninit(); // TODO LARGE BUFFER
                pase.init_with(PaseResponder::init(self.matter, &self.crypto, &self.notify))
                    .handle(exchange)
                    .await
            }
            OpCode::CASESigma1 => {
                let mut case = MaybeUninit::uninit(); // TODO LARGE BUFFER
                case.init_with(CaseResponder::init(self.matter, &self.crypto))
                    .handle(exchange)
                    .await
            }
            #[cfg(feature = "groups")]
            OpCode::MsgCounterSyncReq => {
                // The receive path has already checked this landed on a
                // group session with a destination matching one of our
                // fabric node ids.
                mcsp::respond(self.matter, &self.crypto, exchange).await
            }
            OpCode::MsgCounterSyncResp => {
                // Unsolicited in the accessory role; a controller may hook it.
                self.handler.mcsp_resp(exchange).await
            }
            OpCode::CheckIn => {
                // Unexpected in the accessory role (we are a Check-In *server*);
                // a controller may hook it to receive Check-In notifications.
                self.handler.check_in(exchange).await
            }
            opcode => {
                error!("Invalid opcode: {:?}", opcode);
                Err(ScErrorCode::InvalidMessage.into())
            }
        }
    }
}

/// Acknowledge the received message and flush the acknowledgement, so that the peer
/// does not retransmit it while a long computation blocks the executor.
async fn acknowledge_and_flush(exchange: &mut Exchange<'_>) -> Result<(), TransportError> {
    exchange.acknowledge().await?;
    exchange.flush().await
}

/// Tell the peer that the handshake failed.
///
/// Nothing is sent when the exchange failed, or when the peer ended the handshake itself.
/// This is best effort: `err` says more than a report that cannot be sent.
async fn report_failure(exchange: &mut Exchange<'_>, err: &ScError) {
    let status = match err.code() {
        ScErrorCode::Transport(_)
        | ScErrorCode::StatusBusy
        | ScErrorCode::StatusNoSharedTrustRoots
        | ScErrorCode::StatusInvalidParameter => return,
        ScErrorCode::NoFabric => ScStatusErrorCode::NoSharedTrustRoots,
        ScErrorCode::NotAuthenticated
        | ScErrorCode::InvalidMessage
        | ScErrorCode::Crypto
        | ScErrorCode::TransportNotSupported => ScStatusErrorCode::InvalidParameter,
    };

    let _ = complete_with_status(exchange, status.into(), &[]).await;
}

/// The opcode of the received handshake message.
///
/// A status report instead of it means that the peer ended the handshake. It is returned
/// as the error it stands for.
fn rx_opcode(exchange: &Exchange<'_>) -> Result<OpCode, ScError> {
    let rx = exchange.rx()?;
    let meta = rx.meta();

    if meta.is_sc_status() {
        let mut rb = ReadBuf::new(rx.payload());

        return Err(status_error(&StatusReport::read(&mut rb)?).into());
    }

    if meta.proto_id != PROTO_ID_SECURE_CHANNEL {
        error!("Invalid protocol: {}", meta.proto_id);
        return Err(ScErrorCode::InvalidMessage.into());
    }

    Ok(meta
        .opcode()
        .map_err(|err| err.convert(ScErrorCode::InvalidMessage))?)
}

/// Check that the received message is the expected one, see [`rx_opcode`].
fn check_opcode(exchange: &Exchange<'_>, opcode: OpCode) -> Result<(), ScError> {
    let their_opcode = rx_opcode(exchange)?;

    if their_opcode == opcode {
        Ok(())
    } else {
        error!("Invalid opcode: {:?}, expected: {:?}", their_opcode, opcode);
        Err(ScErrorCode::InvalidMessage.into())
    }
}

/// Check that the received message is the status report with which the peer ends a
/// successful handshake.
fn check_established(exchange: &Exchange<'_>) -> Result<(), ScError> {
    let rx = exchange.rx()?;

    if !rx.meta().is_sc_status() {
        error!("Invalid message: {}, expected a status report", rx.meta());
        return Err(ScErrorCode::InvalidMessage.into());
    }

    let mut rb = ReadBuf::new(rx.payload());
    let status = StatusReport::read(&mut rb)?;

    if ScStatusCode::from_report(&status) == Some(ScStatusCode::Success) {
        Ok(())
    } else {
        Err(status_error(&status).into())
    }
}

/// The error for a status report with which the peer ended the handshake.
fn status_error(status: &StatusReport<'_>) -> ScErrorCode {
    warn!("The peer ended the handshake: {:?}", status);

    ScErrorCode::for_status(match ScStatusCode::from_report(status) {
        Some(ScStatusCode::Error(status)) => status,
        // An unknown code, one of another protocol, or a success that came too early
        _ => ScStatusErrorCode::InvalidParameter,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::im::IM_REVISION;
    use crate::transport::mrp::MRP_BASE_RETRY_INTERVAL_MS;
    use crate::transport::{Transport, TransportHost};
    use crate::ScHost;
    use rs_matter_node_core::basic_info::{
        BasicInfoConfig, DEFAULT_DATA_MODEL_REVISION, DEFAULT_MATTER_SPEC_VERSION,
        DEFAULT_MAX_PATHS_PER_INVOKE,
    };
    use rs_matter_node_core::icd::{IcdAdvertisement, IcdOperatingMode};
    use rs_matter_node_core::test_device::TEST_DEV_DET;

    /// A node with what `local_session_parameters` reads from it.
    struct TestHost {
        transport: Transport,
        dev_det: &'static BasicInfoConfig<'static>,
        icd: Option<IcdAdvertisement>,
    }

    impl TestHost {
        fn new(dev_det: &'static BasicInfoConfig<'static>, icd: Option<IcdAdvertisement>) -> Self {
            Self {
                transport: Transport::new(None),
                dev_det,
                icd,
            }
        }
    }

    impl TransportHost for TestHost {
        fn transport(&self) -> &Transport {
            &self.transport
        }

        fn with_fabrics(
            &self,
            _f: &mut dyn FnMut(&mut crate::transport::session::Sessions, &crate::fabric::Fabrics),
        ) {
            unimplemented!()
        }

        fn mdns_services(
            &self,
            _f: &mut dyn FnMut(
                crate::transport::network::MatterLocalService,
            ) -> Result<(), crate::transport::network::NetworkError>,
        ) -> Result<(), crate::transport::network::NetworkError> {
            unimplemented!()
        }

        fn dev_det(&self) -> &BasicInfoConfig<'_> {
            self.dev_det
        }

        fn port(&self) -> u16 {
            0
        }

        fn icd_advertisement(&self) -> Option<IcdAdvertisement> {
            self.icd
        }

        #[cfg(feature = "groups")]
        fn groupcast_testing(&self) -> &crate::transport::groupcast::TestingBridge {
            unimplemented!()
        }
    }

    impl ScHost for TestHost {
        fn with_sc_state<F, R>(&self, _f: F) -> R
        where
            F: FnOnce(&mut crate::ScState) -> R,
        {
            unimplemented!()
        }

        fn case_setups(&self) -> &crate::case::CaseSetups {
            unimplemented!()
        }
    }

    /// The session parameters a node sends always carry the fields the spec
    /// requires: the revisions, the max paths per invoke and - because those
    /// follow it - the active interval, defaulted when none is configured.
    #[test]
    fn any_report_of_the_peer_is_a_status() {
        use crate::{
            status_error, GeneralCode, ScErrorCode, ScStatusCode, ScStatusErrorCode, StatusReport,
        };

        let report = |status| ScStatusCode::Error(status).as_report(&[]);

        let busy = report(ScStatusErrorCode::Busy);
        let other_protocol = StatusReport {
            proto_id: 1,
            ..busy.clone()
        };
        let unknown = StatusReport {
            general_code: GeneralCode::Failure,
            proto_code: 0xffff,
            ..busy.clone()
        };

        for (report, expected) in [
            (busy, ScErrorCode::StatusBusy),
            (
                report(ScStatusErrorCode::NoSharedTrustRoots),
                ScErrorCode::StatusNoSharedTrustRoots,
            ),
            (
                report(ScStatusErrorCode::InvalidParameter),
                ScErrorCode::StatusInvalidParameter,
            ),
            (other_protocol, ScErrorCode::StatusInvalidParameter),
            (unknown, ScErrorCode::StatusInvalidParameter),
            (
                ScStatusCode::Success.as_report(&[]),
                ScErrorCode::StatusInvalidParameter,
            ),
            (
                ScStatusCode::CloseSession.as_report(&[]),
                ScErrorCode::StatusInvalidParameter,
            ),
        ] {
            assert_eq!(status_error(&report), expected, "{report:?}");
        }
    }

    #[test]
    fn local_session_parameters_carry_the_required_fields() {
        let params = crate::local_session_parameters(&TestHost::new(&TEST_DEV_DET, None));

        assert_eq!(params.sii, None);
        assert_eq!(params.sai, Some(MRP_BASE_RETRY_INTERVAL_MS));
        assert_eq!(params.sat, None);
        assert_eq!(params.dm_revision, Some(DEFAULT_DATA_MODEL_REVISION));
        assert_eq!(params.im_revision, Some(IM_REVISION as u16));
        assert_eq!(params.spec_version, Some(DEFAULT_MATTER_SPEC_VERSION));
        assert_eq!(
            params.max_paths_per_invoke,
            Some(DEFAULT_MAX_PATHS_PER_INVOKE)
        );
    }

    /// An ICD advertises the same intervals as over mDNS - the SII capped while
    /// a LIT-capable device operates as a SIT, none while it operates as a LIT,
    /// its slow poll when none is configured - and its Active Mode Threshold as
    /// the SAT.
    #[test]
    fn local_session_parameters_of_an_icd() {
        const DEV_DET: BasicInfoConfig<'static> = BasicInfoConfig {
            sai: Some(700),
            sii: Some(300_000),
            ..TEST_DEV_DET
        };

        let adv = |operating_mode, slow_poll_ms| IcdAdvertisement {
            active_threshold_ms: 5000,
            slow_poll_ms,
            operating_mode,
            idle_mode_duration_s: 300,
        };

        let params = crate::local_session_parameters(&TestHost::new(
            &DEV_DET,
            Some(adv(Some(IcdOperatingMode::Sit), 15_000)),
        ));
        assert_eq!(
            (params.sai, params.sii, params.sat),
            (Some(700), Some(15_000), Some(5000))
        );

        let params = crate::local_session_parameters(&TestHost::new(
            &DEV_DET,
            Some(adv(Some(IcdOperatingMode::Lit), 300_000)),
        ));
        assert_eq!(
            (params.sai, params.sii, params.sat),
            (Some(700), None, Some(5000))
        );

        // A SIT-only ICD advertises its configured SII.
        let params =
            crate::local_session_parameters(&TestHost::new(&DEV_DET, Some(adv(None, 15_000))));
        assert_eq!((params.sii, params.sat), (Some(300_000), Some(5000)));

        // An ICD with no configured SII advertises its slow poll.
        let params =
            crate::local_session_parameters(&TestHost::new(&TEST_DEV_DET, Some(adv(None, 15_000))));
        assert_eq!(params.sii, Some(15_000));
    }

    #[test]
    fn local_session_parameters_for_tcp_device() {
        let host = TestHost::new(&TEST_DEV_DET, None);
        let udp_params = crate::local_session_parameters(&host);
        assert_eq!(udp_params.supported_transports, None);
        assert_eq!(udp_params.max_tcp_message_size, None);

        host.transport().set_tcp_capability(
            crate::transport::network::tcp::TcpCapability::ServerOnly(4096),
        );
        let server_params = crate::local_session_parameters(&host);
        assert_eq!(
            server_params.supported_transports,
            Some(crate::SUPPORTED_TRANSPORTS_TCP_SERVER)
        );
        assert_eq!(server_params.max_tcp_message_size, Some(4096));

        host.transport().set_tcp_capability(
            crate::transport::network::tcp::TcpCapability::ClientAndServer(
                crate::transport::MAX_RX_BUF_SIZE as u32,
            ),
        );
        let tcp_params = crate::local_session_parameters(&host);
        assert_eq!(
            tcp_params.supported_transports,
            Some(crate::SUPPORTED_TRANSPORTS_TCP_CLIENT | crate::SUPPORTED_TRANSPORTS_TCP_SERVER)
        );
        assert_eq!(
            tcp_params.max_tcp_message_size,
            Some(crate::transport::MAX_RX_BUF_SIZE as u32)
        );
    }

    #[test]
    fn session_parameters_tcp_tlv_roundtrip() {
        use crate::tlv::{FromTLV, TLVElement, ToTLV};

        let host = TestHost::new(&TEST_DEV_DET, None);
        host.transport().set_tcp_capability(
            crate::transport::network::tcp::TcpCapability::ClientAndServer(
                crate::transport::MAX_RX_BUF_SIZE as u32,
            ),
        );

        let params = crate::local_session_parameters(&host);
        let mut buf = [0u8; 128];
        let mut wb = crate::utils::storage::WriteBuf::new(&mut buf);
        params
            .to_tlv(&crate::tlv::TLVTag::Anonymous, &mut wb)
            .unwrap();

        let decoded = crate::SessionParameters::from_tlv(&TLVElement::new(wb.as_slice())).unwrap();
        assert_eq!(
            decoded.supported_transports,
            Some(crate::SUPPORTED_TRANSPORTS_TCP_CLIENT | crate::SUPPORTED_TRANSPORTS_TCP_SERVER)
        );
        assert_eq!(
            decoded.max_tcp_message_size,
            Some(crate::transport::MAX_RX_BUF_SIZE as u32)
        );
    }
}
