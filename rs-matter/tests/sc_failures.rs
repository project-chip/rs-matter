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

//! What the peer is told when a CASE or PASE handshake fails, and which error the
//! initiator gets.
//!
//! One side is the real one. The other is scripted by the test, over an exchange on a
//! plaintext session.

#![cfg(all(feature = "std", feature = "async-io"))]

#[allow(dead_code)]
mod common;

use core::num::NonZeroU8;
use core::pin::pin;

use rs_matter::cert::gen::VALID_FOREVER;
use rs_matter::cert::MAX_CERT_TLV_AND_ASN1_LEN;
use rs_matter::crypto::{
    test_only_crypto, CanonAeadKey, CanonPkcPublicKey, CanonPkcSecretKey, Crypto, PublicKey,
    SecretKey, SigningSecretKey,
};
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM};
use rs_matter::error::Error;
use rs_matter::onboard::cac::RcacGenerator;
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::respond::Responder;
use rs_matter::sc::case::CaseInitiator;
use rs_matter::sc::pase::{PaseInitiator, MAX_COMM_WINDOW_TIMEOUT_SECS};
use rs_matter::sc::{
    complete_with_status, OpCode, ScErrorCode, ScStatusCode, ScStatusErrorCode, SecureChannel,
    StatusReport,
};
use rs_matter::tlv::{TLVTag, TLVWrite};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::{Address, NoNetwork};
use rs_matter::utils::futures::{join, select, Coalesce, Either};
use rs_matter::utils::storage::{ReadBuf, WriteBuf};
use rs_matter::utils::timers::{Duration, Timer};
use rs_matter::Matter;

use crate::common::{
    create_localhost_socket_pair, init_env_logger, run_device_controller, run_with_transport,
    TEST_CTL_DET_MRP, TEST_DEV_DET_MRP,
};

const PASSCODE: u32 = 20202021;
const DEVICE_NODE_ID: u64 = 200;

/// Not TLV.
const GARBAGE: &[u8] = &[0xff; 8];
/// A structure without any of the fields a message has.
const EMPTY_STRUCT: &[u8] = &[0x15, 0x18];

const INVALID_PARAMETER: Option<u16> = Some(ScStatusErrorCode::InvalidParameter as u16);

/// The code of the status report the peer sends next, or `None` if it sends nothing.
async fn next_status(exchange: &mut Exchange<'_>) -> Option<u16> {
    let mut recv = pin!(exchange.recv());
    let mut timeout = pin!(Timer::after(Duration::from_millis(700)));

    match select(&mut recv, &mut timeout).await {
        Either::First(rx) => {
            let rx = rx.unwrap();
            assert!(rx.meta().is_sc_status(), "unexpected {}", rx.meta());

            let mut rb = ReadBuf::new(rx.payload());
            Some(StatusReport::read(&mut rb).unwrap().proto_code)
        }
        Either::Second(()) => None,
    }
}

/// Run `test` with the transports of a device and a controller. The device also runs its
/// responder if `respond` is set, or else `test` has to answer for it.
fn run<F>(respond: bool, test: F)
where
    F: for<'a> AsyncFnOnce(&'a Matter<'static>, &'a Matter<'static>, Address),
{
    init_env_logger();

    let crypto = test_only_crypto();

    let device = Matter::new(&TEST_DEV_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
    let controller = Matter::new(&TEST_CTL_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);

    let (device_socket, controller_socket) = create_localhost_socket_pair();
    let device_addr = Address::Udp(device_socket.get_ref().local_addr().unwrap());

    let responder = Responder::new(
        "device",
        SecureChannel::new(&device, &crypto, &()),
        &device,
        0,
    );

    let device_fut = async {
        select(
            async {
                Ok(device
                    .run(&crypto, &device_socket, &device_socket, NoNetwork)
                    .await?)
            },
            async {
                if respond {
                    responder.run::<4>().await
                } else {
                    core::future::pending().await
                }
            },
        )
        .coalesce()
        .await
    };

    let controller_fut = run_with_transport(
        controller.run(&crypto, &controller_socket, &controller_socket, NoNetwork),
        async {
            test(&device, &controller, device_addr).await;
            Ok::<_, Error>(())
        },
    );

    futures_lite::future::block_on(run_device_controller(device_fut, controller_fut)).unwrap();
}

/// Put the controller on a fabric.
fn add_fabric(matter: &Matter<'_>) -> NonZeroU8 {
    let crypto = test_only_crypto();

    let mut rcac_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut rcac_gen = RcacGenerator::new(&mut rcac_buf);
    let (rcac_key, rcac) = rcac_gen.generate(&crypto, 1, VALID_FOREVER).unwrap();

    let key = crypto.generate_secret_key().unwrap();
    let mut csr_buf = [0u8; 256];
    let csr = key.csr(&mut csr_buf).unwrap();
    let mut canon_key = CanonPkcSecretKey::new();
    key.write_canon(&mut canon_key).unwrap();

    let mut noc_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut noc_gen = NocGenerator::create(rcac_key.reference(), rcac, &[], &mut noc_buf).unwrap();
    let noc = noc_gen
        .generate(&crypto, csr, 100, &[], VALID_FOREVER)
        .unwrap();

    matter.with_state(|state| {
        state
            .fabrics
            .add(
                &crypto,
                canon_key.reference(),
                rcac,
                noc,
                &[],
                Some(CanonAeadKey::new().reference()),
                0xFFF1,
                100,
            )
            .unwrap()
            .fab_idx()
    })
}

/// A structure with the given octet strings, from tag 1 on.
fn octets_struct(fields: &[&[u8]]) -> Vec<u8> {
    let mut buf = [0; 256];
    let mut wb = WriteBuf::new(&mut buf);

    wb.start_struct(&TLVTag::Anonymous).unwrap();
    for (tag, field) in (1..).zip(fields) {
        wb.str(&TLVTag::Context(tag), field).unwrap();
    }
    wb.end_container().unwrap();

    wb.as_slice().to_vec()
}

fn pbkdf_param_request() -> Vec<u8> {
    let mut buf = [0; 128];
    let mut wb = WriteBuf::new(&mut buf);

    wb.start_struct(&TLVTag::Anonymous).unwrap();
    wb.str(&TLVTag::Context(1), &[7; 32]).unwrap();
    wb.u16(&TLVTag::Context(2), 1234).unwrap();
    wb.u16(&TLVTag::Context(3), 0).unwrap();
    wb.bool(&TLVTag::Context(4), false).unwrap();
    wb.end_container().unwrap();

    wb.as_slice().to_vec()
}

fn open_window(device: &Matter<'_>) {
    device
        .open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, test_only_crypto(), &())
        .unwrap();
}

/// Each test uses one `crypto` for all its exchanges. Another one would start with the same
/// random numbers, and the device would take the messages for duplicates.
async fn plaintext_exchange<'a, C: Crypto>(
    matter: &'a Matter<'_>,
    crypto: &C,
    peer: Address,
) -> Exchange<'a> {
    Exchange::initiate_plaintext(matter.transport(), crypto, peer)
        .await
        .unwrap()
}

/// Send a message, and check the opcode of the answer.
async fn request(exchange: &mut Exchange<'_>, opcode: OpCode, payload: &[u8], answer: OpCode) {
    exchange.send(opcode, payload).await.unwrap();

    let rx = exchange.recv().await.unwrap();
    assert_eq!(rx.meta().opcode::<OpCode>().unwrap(), answer);
}

/// How the scripted device answers the first message of a handshake.
enum Answer {
    Message(OpCode, Vec<u8>),
    Status(ScStatusCode),
}

/// Answer a handshake of the controller, and return the status report it ends with.
async fn answer(device: &Matter<'_>, answer: &Answer) -> Option<u16> {
    let mut exchange = Exchange::accept(device.transport()).await.unwrap();
    exchange.recv().await.unwrap();

    match answer {
        Answer::Message(opcode, payload) => exchange.send(*opcode, payload).await.unwrap(),
        Answer::Status(status) => complete_with_status(&mut exchange, *status, &[])
            .await
            .unwrap(),
    }

    next_status(&mut exchange).await
}

/// A device answers a malformed message of a handshake, rather than let the initiator
/// wait.
#[test]
fn test_responder_answers_malformed_messages() {
    run(true, async |device, controller, addr| {
        let crypto = test_only_crypto();
        open_window(device);

        for (opcode, payload) in [
            (OpCode::CASESigma1, GARBAGE),
            (OpCode::CASESigma1, EMPTY_STRUCT),
            (OpCode::PBKDFParamRequest, GARBAGE),
            (OpCode::PBKDFParamRequest, EMPTY_STRUCT),
        ] {
            let mut exchange = plaintext_exchange(controller, &crypto, addr).await;
            exchange.send(opcode, payload).await.unwrap();

            assert_eq!(
                next_status(&mut exchange).await,
                INVALID_PARAMETER,
                "{opcode:?} {payload:02x?}"
            );
        }

        // Pake1, and a message which is not Pake1
        for (opcode, payload) in [
            (OpCode::PASEPake1, GARBAGE.to_vec()),
            (OpCode::PASEPake1, octets_struct(&[&[4; 64]])),
            (OpCode::PASEPake3, octets_struct(&[&[0; 32]])),
        ] {
            let mut exchange = plaintext_exchange(controller, &crypto, addr).await;
            request(
                &mut exchange,
                OpCode::PBKDFParamRequest,
                &pbkdf_param_request(),
                OpCode::PBKDFParamResponse,
            )
            .await;
            exchange.send(opcode, &payload).await.unwrap();

            assert_eq!(
                next_status(&mut exchange).await,
                INVALID_PARAMETER,
                "{opcode:?} {payload:02x?}"
            );
        }

        // Pake3, malformed and with the wrong confirmation value
        let mut pa = CanonPkcPublicKey::new();
        crypto
            .generate_secret_key()
            .unwrap()
            .pub_key()
            .unwrap()
            .write_canon(&mut pa)
            .unwrap();

        for payload in [
            GARBAGE.to_vec(),
            octets_struct(&[&[0; 31]]),
            octets_struct(&[&[0; 32]]),
        ] {
            let mut exchange = plaintext_exchange(controller, &crypto, addr).await;
            request(
                &mut exchange,
                OpCode::PBKDFParamRequest,
                &pbkdf_param_request(),
                OpCode::PBKDFParamResponse,
            )
            .await;
            request(
                &mut exchange,
                OpCode::PASEPake1,
                &octets_struct(&[pa.access()]),
                OpCode::PASEPake2,
            )
            .await;
            exchange.send(OpCode::PASEPake3, &payload).await.unwrap();

            assert_eq!(
                next_status(&mut exchange).await,
                INVALID_PARAMETER,
                "{payload:02x?}"
            );
        }
    });
}

/// A device without an open commissioning window does not answer a PASE attempt.
#[test]
fn test_responder_without_window_does_not_answer_pase() {
    run(true, async |_, controller, addr| {
        let crypto = test_only_crypto();

        for payload in [&pbkdf_param_request()[..], GARBAGE] {
            let mut exchange = plaintext_exchange(controller, &crypto, addr).await;
            exchange
                .send(OpCode::PBKDFParamRequest, payload)
                .await
                .unwrap();

            assert_eq!(next_status(&mut exchange).await, None, "{payload:02x?}");
        }
    });
}

/// An initiator answers a malformed message of the device, and not a status report with
/// which the device has ended the handshake.
#[test]
fn test_initiator_answers_malformed_messages_only() {
    run(false, async |device, controller, addr| {
        let crypto = test_only_crypto();
        let fab_idx = add_fabric(controller);

        let statuses = || {
            [
                (ScStatusErrorCode::Busy.into(), ScErrorCode::StatusBusy),
                (
                    ScStatusErrorCode::NoSharedTrustRoots.into(),
                    ScErrorCode::StatusNoSharedTrustRoots,
                ),
                (
                    ScStatusErrorCode::InvalidParameter.into(),
                    ScErrorCode::StatusInvalidParameter,
                ),
                // Too early, so the handshake did not succeed
                (ScStatusCode::Success, ScErrorCode::StatusInvalidParameter),
            ]
            .map(|(status, code)| (Answer::Status(status), code, None))
        };
        let malformed = |opcode, payload: Vec<u8>| {
            (
                Answer::Message(opcode, payload),
                ScErrorCode::InvalidMessage,
                INVALID_PARAMETER,
            )
        };

        let case = [
            malformed(OpCode::CASESigma2, GARBAGE.to_vec()),
            malformed(OpCode::CASESigma2, EMPTY_STRUCT.to_vec()),
            // The controller has not asked to resume a session
            malformed(OpCode::CASESigma2Resume, EMPTY_STRUCT.to_vec()),
            malformed(OpCode::CASESigma3, EMPTY_STRUCT.to_vec()),
        ];

        for (reply, code, status) in case.into_iter().chain(statuses()) {
            let exchange = plaintext_exchange(controller, &crypto, addr).await;
            let (result, reported) = join(
                CaseInitiator::perform(
                    controller,
                    exchange,
                    &crypto,
                    fab_idx,
                    DEVICE_NODE_ID,
                    None,
                ),
                answer(device, &reply),
            )
            .await;

            assert_eq!(result.unwrap_err().code(), code);
            assert_eq!(reported, status, "{code:?}");
        }

        let pase = [
            malformed(OpCode::PBKDFParamResponse, GARBAGE.to_vec()),
            malformed(OpCode::PBKDFParamResponse, EMPTY_STRUCT.to_vec()),
            malformed(OpCode::PASEPake2, EMPTY_STRUCT.to_vec()),
        ];

        for (reply, code, status) in pase.into_iter().chain(statuses()) {
            let exchange = plaintext_exchange(controller, &crypto, addr).await;
            let (result, reported) = join(
                PaseInitiator::perform(controller, exchange, &crypto, PASSCODE, None),
                answer(device, &reply),
            )
            .await;

            assert_eq!(result.unwrap_err().code(), code);
            assert_eq!(reported, status, "{code:?}");
        }
    });
}

/// An initiator that resumes a session answers a Sigma2_Resume that is malformed, or
/// whose MIC is wrong.
#[cfg(feature = "case-resumption")]
#[test]
fn test_initiator_answers_wrong_sigma2_resume() {
    use rs_matter::crypto::{CanonPkcSharedSecret, CryptoSensitive};
    use rs_matter::sc::case::ResumableSession;

    run(false, async |device, controller, addr| {
        let crypto = test_only_crypto();
        let fab_idx = add_fabric(controller);

        controller.with_state(|state| {
            state.resumption.insert_or_update(ResumableSession {
                fab_idx,
                peer_nodeid: DEVICE_NODE_ID,
                peer_cat_ids: Default::default(),
                resumption_id: CryptoSensitive::new(),
                shared_secret: CanonPkcSharedSecret::new(),
            })
        });

        let sigma2_resume = |resumption_id: &[u8]| {
            let mut buf = [0; 128];
            let mut wb = WriteBuf::new(&mut buf);

            wb.start_struct(&TLVTag::Anonymous).unwrap();
            wb.str(&TLVTag::Context(1), resumption_id).unwrap();
            wb.str(&TLVTag::Context(2), &[0; 16]).unwrap();
            wb.u16(&TLVTag::Context(3), 1234).unwrap();
            wb.end_container().unwrap();

            wb.as_slice().to_vec()
        };

        for (payload, code) in [
            (GARBAGE.to_vec(), ScErrorCode::InvalidMessage),
            (sigma2_resume(&[1; 15]), ScErrorCode::InvalidMessage),
            (sigma2_resume(&[1; 16]), ScErrorCode::NotAuthenticated),
        ] {
            let exchange = plaintext_exchange(controller, &crypto, addr).await;
            let (result, reported) = join(
                CaseInitiator::perform(
                    controller,
                    exchange,
                    &crypto,
                    fab_idx,
                    DEVICE_NODE_ID,
                    None,
                ),
                answer(device, &Answer::Message(OpCode::CASESigma2Resume, payload)),
            )
            .await;

            assert_eq!(result.unwrap_err().code(), code);
            assert_eq!(reported, INVALID_PARAMETER, "{code:?}");
        }
    });
}

/// The caller can tell a wrong passcode from a device that is busy.
#[test]
fn test_pase_wrong_passcode_and_busy() {
    run(true, async |device, controller, addr| {
        let crypto = test_only_crypto();
        open_window(device);

        let pase = async |passcode| {
            let exchange = plaintext_exchange(controller, &crypto, addr).await;

            PaseInitiator::perform(controller, exchange, &crypto, passcode, None)
                .await
                .map_err(|err| err.code())
        };

        assert_eq!(pase(PASSCODE + 1).await, Err(ScErrorCode::NotAuthenticated));

        // Another handshake is in progress
        let mut exchange = plaintext_exchange(controller, &crypto, addr).await;
        request(
            &mut exchange,
            OpCode::PBKDFParamRequest,
            &pbkdf_param_request(),
            OpCode::PBKDFParamResponse,
        )
        .await;
        assert_eq!(pase(PASSCODE).await, Err(ScErrorCode::StatusBusy));

        // It fails, and the next one goes through
        exchange.send(OpCode::PASEPake1, GARBAGE).await.unwrap();
        assert_eq!(next_status(&mut exchange).await, INVALID_PARAMETER);
        assert!(pase(PASSCODE).await.is_ok());
    });
}
