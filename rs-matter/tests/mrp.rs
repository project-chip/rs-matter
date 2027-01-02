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

//! Message Reliability Protocol (MRP) tests over an in-memory, deliberately
//! unreliable link.
//!
//! Two `Matter` instances (a device running the e2e Interaction Model handler
//! and a client) are connected over two zero-copy channels, exactly like the
//! `E2eRunner`, except that the sending side of each channel is wrapped in a
//! `LossySend` that can drop or duplicate packets according to a policy and
//! keeps statistics about what the transport asked it to send.
//!
//! What the tests prove:
//! - a read, a write, an invoke and a subscribe all complete when every third
//!   packet is lost in both directions, and the loss is recovered through
//!   retransmissions (visible in the link statistics);
//! - when every packet is delivered twice, the duplicates are absorbed by the
//!   message-counter window: the device processes (and answers) each request
//!   exactly once, and the client sees exactly one response per request;
//! - a reliable message which the peer receives but never answers is still
//!   acknowledged with a standalone ack, so the sender stops retransmitting
//!   without ever receiving an application message;
//! - requests beyond the device's handlers are dropped without an ack and
//!   retransmitted, so they do not hold up the acks the busy handlers wait for;
//! - so are the reports of many devices which arrive all at once at a controller
//!   with the default number of handlers, and every report is answered;
//! - a peer which acknowledges, calls `Exchange::flush` and then blocks the
//!   executor (as slow PASE / CASE crypto does) gets no retransmission;
//! - a reliable message that is never delivered fails at the sender with
//!   `TxTimeout` after the maximum number of transmissions, instead of hanging.
//!
//! Both nodes advertise a small session active interval so that
//! retransmissions happen within tens of milliseconds.

#![cfg(all(feature = "std", feature = "async-io"))]

use core::cell::{Cell, RefCell};
use core::future::Future;
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use core::num::NonZeroU8;
use core::pin::pin;

use embassy_sync::channel::Channel as ChannelQueue;
use embassy_sync::zerocopy_channel::{Channel, Receiver, Sender};

use log::info;

use anyhow::Error;
use rs_matter::acl::{AclEntry, AuthMode};
use rs_matter::crypto::{test_only_crypto, CanonAeadKey, Crypto};
use rs_matter::dm::clusters::app::on_off::{self, test::TestOnOffDeviceLogic};
use rs_matter::dm::clusters::basic_info::BasicInfoConfig;
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::{Dataver, DmError, Privilege};
use rs_matter::im::encoding::ReportDataResp;
use rs_matter::im::{
    AttrPath, AttrStatus, GenericPath, ImStatusCode, InteractionModel, InteractionModelState,
    OpCode, ReportContext, ReportDataHandler, StatusResp, SubscribeResp,
    PROTO_ID_INTERACTION_MODEL,
};
use rs_matter::persist::DummyKvBlobStore;
use rs_matter::respond::{DefaultResponder, ExchangeHandler, Responder};
use rs_matter::sc::{ExchangeInitiator as _, ScError};
use rs_matter::sc::{OpCode as ScOpCode, PROTO_ID_SECURE_CHANNEL};
use rs_matter::tlv::{FromTLV, TLVElement, TLVTag};
use rs_matter::transport::exchange::{Exchange, MessageMeta};
use rs_matter::transport::network::{
    Address, NetworkError, NetworkReceive, NetworkSend, NoNetwork, MAX_RX_PACKET_SIZE,
    MAX_TX_PACKET_SIZE,
};
use rs_matter::transport::packet::PacketHdr;
use rs_matter::transport::session::{NocCatIds, PeerMrpParams, ReservedSession, SessionMode};
use rs_matter::transport::MatterBuffers;
use rs_matter::transport::{TransportError, TransportErrorCode};
use rs_matter::utils::futures::{join_array, select, select3, Coalesce, Either, Either3};
use rs_matter::utils::storage::{self, ParseBuf, WriteBuf};
use rs_matter::utils::sync::blocking::raw::MatterRawMutex;
use rs_matter::utils::timers::{Duration, Instant, Timer};
use rs_matter::{Matter, MATTER_PORT};

use crate::common::e2e::im::attributes::TestAttrData;
use crate::common::e2e::im::echo_cluster;
use crate::common::e2e::im::handler::E2eTestHandler;
use crate::common::e2e::im::{ReplyProcessor, TestReportDataMsg, TestSubscribeReq};
use crate::common::e2e::test::E2eTest;
use crate::common::e2e::tlv::{TLVTest, TestToTLV};
use crate::common::init_env_logger;

#[allow(dead_code)]
mod common;

/// Node ID of the device under test.
const DEVICE_NODE_ID: u64 = 123456;
/// Node ID of the client driving the tests.
const CLIENT_NODE_ID: u64 = 445566;

/// Session active interval advertised by both nodes, in milliseconds.
///
/// Drives the MRP retransmission back-off, so the tests recover from
/// packet loss in tens of milliseconds rather than seconds.
const FAST_SAI_MS: u32 = 50;

/// Upper bound for a whole test scenario.
const SCENARIO_TIMEOUT_SECS: u64 = 60;

/// How long `SlowHandler` blocks the executor: several of the client's
/// retransmission intervals (`FAST_SAI_MS`).
const SLOW_HANDLER_BLOCK_MS: u64 = 300;

/// Fake peer address recorded in the pre-installed sessions.
const SESSION_ADDR: Address =
    Address::Udp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));

/// `TEST_DEV_DET` with fast MRP intervals.
const FAST_MRP_DEV_DET: BasicInfoConfig = BasicInfoConfig {
    sai: Some(FAST_SAI_MS),
    sii: Some(FAST_SAI_MS),
    ..TEST_DEV_DET
};

/// How a `LossySend` treats the packets the transport hands it.
#[derive(Debug, Clone, Copy)]
enum LossMode {
    /// Deliver everything.
    Reliable,
    /// Drop every `n`-th packet (the `n`-th, `2n`-th, ...).
    DropEveryNth(u32),
    /// Deliver every packet twice.
    DuplicateAll,
    /// Deliver nothing.
    DropAll,
    /// Drop MRP standalone acks, deliver everything else.
    DropStandaloneAcks,
}

/// What the transport asked one direction of the link to send.
struct LinkStats {
    /// Node ID of the node sending over this direction of the link; needed
    /// to decrypt the packet headers.
    sender_nodeid: u64,
    /// The loss policy currently applied to this direction of the link.
    mode: Cell<LossMode>,
    /// Packets handed to the link by the transport.
    offered: Cell<u32>,
    /// Packets actually pushed into the pipe, duplicates included.
    delivered: Cell<u32>,
    /// Packets the policy dropped.
    dropped: Cell<u32>,
    /// Offered packets whose message counter was seen before, i.e. MRP
    /// retransmissions.
    retransmissions: Cell<u32>,
    /// Offered packets which are MRP standalone acks.
    standalone_acks: Cell<u32>,
    /// Offered packets carrying an Interaction Model message.
    im_messages: Cell<u32>,
    /// Message counters seen so far.
    seen_ctrs: RefCell<Vec<u32>>,
}

impl LinkStats {
    fn new(sender_nodeid: u64) -> Self {
        Self {
            sender_nodeid,
            mode: Cell::new(LossMode::Reliable),
            offered: Cell::new(0),
            delivered: Cell::new(0),
            dropped: Cell::new(0),
            retransmissions: Cell::new(0),
            standalone_acks: Cell::new(0),
            im_messages: Cell::new(0),
            seen_ctrs: RefCell::new(Vec::new()),
        }
    }

    /// Record a packet offered to the link. Return `true` if it is an MRP
    /// standalone ack.
    fn record(&self, data: &[u8]) -> bool {
        self.offered.set(self.offered.get() + 1);

        let Some((ctr, proto_id, opcode)) = decode_hdr(data, self.sender_nodeid) else {
            panic!("Undecodable packet on the link");
        };

        let mut seen = self.seen_ctrs.borrow_mut();
        if seen.contains(&ctr) {
            self.retransmissions.set(self.retransmissions.get() + 1);
        } else {
            seen.push(ctr);
        }

        let standalone_ack =
            proto_id == PROTO_ID_SECURE_CHANNEL && opcode == ScOpCode::MRPStandAloneAck as u8;

        if standalone_ack {
            self.standalone_acks.set(self.standalone_acks.get() + 1);
        }

        if proto_id == PROTO_ID_INTERACTION_MODEL {
            self.im_messages.set(self.im_messages.get() + 1);
        }

        standalone_ack
    }

    /// Number of distinct message counters that were offered.
    fn unique(&self) -> u32 {
        self.seen_ctrs.borrow().len() as u32
    }

    /// Zero the packet counters, keeping the message counters seen so far so
    /// that retransmissions of earlier packets are still recognised.
    fn reset_counts(&self) {
        self.offered.set(0);
        self.delivered.set(0);
        self.dropped.set(0);
        self.retransmissions.set(0);
        self.standalone_acks.set(0);
        self.im_messages.set(0);
    }
}

/// Decode the plain and protocol headers of a packet sent by `sender_nodeid`
/// over the test link: `(message counter, protocol ID, protocol opcode)`.
///
/// The pre-installed sessions carry no key material, so the packets are
/// encrypted with an all-zero key.
fn decode_hdr(data: &[u8], sender_nodeid: u64) -> Option<(u32, u16, u8)> {
    let mut data = data.to_vec();
    let mut pb = ParseBuf::new(data.as_mut_slice());
    let mut hdr = PacketHdr::new();

    let key = CanonAeadKey::new();

    hdr.decode_plain_hdr(&mut pb).ok()?;
    hdr.decode_remaining(
        test_only_crypto(),
        Some(key.reference()),
        sender_nodeid,
        &mut pb,
    )
    .ok()?;

    Some((hdr.plain.ctr, hdr.proto.proto_id, hdr.proto.proto_opcode))
}

type Pipe<'a, const N: usize> = Channel<'a, MatterRawMutex, storage::Vec<u8, N>>;

/// The sending half of a pipe, with a loss policy in front of it.
struct LossySend<'a, const N: usize> {
    pipe: Sender<'a, MatterRawMutex, storage::Vec<u8, N>>,
    stats: &'a LinkStats,
}

impl<const N: usize> LossySend<'_, N> {
    async fn deliver(&mut self, data: &[u8]) {
        let mut slot = self.pipe.send().await;

        slot.clear();
        slot.extend_from_slice(data).unwrap();

        slot.send_done();

        self.stats.delivered.set(self.stats.delivered.get() + 1);
    }
}

impl<const N: usize> NetworkSend for LossySend<'_, N> {
    async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), NetworkError> {
        let standalone_ack = self.stats.record(data);

        let mode = self.stats.mode.get();

        let drop = match mode {
            LossMode::Reliable | LossMode::DuplicateAll => false,
            LossMode::DropEveryNth(n) => self.stats.offered.get().is_multiple_of(n),
            LossMode::DropAll => true,
            LossMode::DropStandaloneAcks => standalone_ack,
        };

        if drop {
            self.stats.dropped.set(self.stats.dropped.get() + 1);
            return Ok(());
        }

        self.deliver(data).await;

        if matches!(mode, LossMode::DuplicateAll) {
            self.deliver(data).await;
        }

        Ok(())
    }
}

/// The receiving half of a pipe.
struct PipeRecv<'a, const N: usize>(Receiver<'a, MatterRawMutex, storage::Vec<u8, N>>);

impl<const N: usize> NetworkReceive for PipeRecv<'_, N> {
    async fn wait_available(&mut self) -> Result<(), NetworkError> {
        self.0.receive().await;

        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        let slot = self.0.receive().await;

        let len = slot.len();
        buffer[..len].copy_from_slice(&slot);

        slot.receive_done();

        Ok((len, SESSION_ADDR))
    }
}

/// A `Matter` instance with a single fabric.
fn new_matter() -> Matter<'static> {
    let matter = Matter::new(&FAST_MRP_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT);

    matter.with_state(|state| {
        state.fabrics.add_with_post_init(|_| Ok(())).unwrap();
    });

    matter
}

/// Pre-install a keyless CASE-shaped session towards `remote_nodeid`.
fn install_session(matter: &Matter<'_>, local_nodeid: u64, remote_nodeid: u64) {
    matter.reset_transport().unwrap();

    add_session(matter, local_nodeid, remote_nodeid, 1, SESSION_ADDR);
}

/// Add a keyless CASE-shaped session towards `remote_nodeid` at `peer_addr`, with
/// `sess_id` as its ID on both ends.
fn add_session(
    matter: &Matter<'_>,
    local_nodeid: u64,
    remote_nodeid: u64,
    sess_id: u16,
    peer_addr: Address,
) {
    let mut session = ReservedSession::reserve_now(matter.transport(), test_only_crypto()).unwrap();

    session
        .update(
            local_nodeid,
            remote_nodeid,
            sess_id,
            sess_id,
            peer_addr,
            SessionMode::Case {
                fab_idx: NonZeroU8::new(1).unwrap(),
                cat_ids: NocCatIds::default(),
            },
            None,
            None,
            None,
            None,
        )
        .unwrap();

    session
        .set_peer_mrp_params(&PeerMrpParams {
            sai: Some(FAST_SAI_MS),
            sii: Some(FAST_SAI_MS),
            sat: None,
        })
        .unwrap();

    session.complete();
}

/// Grant the client admin rights on the device.
fn add_admin_acl(matter: &Matter<'_>) {
    let mut acl = AclEntry::new(None, Privilege::ADMIN, AuthMode::Case);
    acl.add_subject(CLIENT_NODE_ID).unwrap();

    matter.with_state(|state| {
        state
            .fabrics
            .fabric_mut(NonZeroU8::new(1).unwrap())
            .unwrap()
            .acl_add(acl)
            .unwrap();
    });
}

/// Run both transports over the lossy link together with the device-side
/// `responder` future, until `client` completes.
///
/// Panics if a transport or the responder exits first, or if the scenario
/// does not complete within `SCENARIO_TIMEOUT_SECS`.
async fn run_link<R, F, T, E>(
    device: &Matter<'_>,
    client: &Matter<'_>,
    device_link: (LossMode, &LinkStats),
    client_link: (LossMode, &LinkStats),
    responder: R,
    client_flow: F,
) -> Result<T, Error>
where
    R: Future<Output = Result<(), E>>,
    F: Future<Output = Result<T, Error>>,
    E: core::fmt::Debug,
{
    let crypto = test_only_crypto();

    device_link.1.mode.set(device_link.0);
    client_link.1.mode.set(client_link.0);

    let mut to_client_buf = [storage::Vec::new(); 1];
    let mut to_device_buf = [storage::Vec::new(); 1];

    let mut to_client = Pipe::<MAX_RX_PACKET_SIZE>::new(&mut to_client_buf);
    let mut to_device = Pipe::<MAX_TX_PACKET_SIZE>::new(&mut to_device_buf);

    let (device_send, client_recv) = to_client.split();
    let (client_send, device_recv) = to_device.split();

    let mut transports = pin!(select3(
        device.run(
            &crypto,
            LossySend {
                pipe: device_send,
                stats: device_link.1,
            },
            PipeRecv(device_recv),
            NoNetwork,
        ),
        client.run(
            &crypto,
            LossySend {
                pipe: client_send,
                stats: client_link.1,
            },
            PipeRecv(client_recv),
            NoNetwork,
        ),
        responder,
    ));

    let mut client_flow = pin!(client_flow);
    let mut timeout = pin!(Timer::after(Duration::from_secs(SCENARIO_TIMEOUT_SECS)));

    match select3(&mut transports, &mut client_flow, &mut timeout).await {
        Either3::First(result) => panic!("Transport or responder exited prematurely: {result:?}"),
        Either3::Second(result) => result,
        Either3::Third(_) => panic!("Scenario timed out after {SCENARIO_TIMEOUT_SECS}s"),
    }
}

/// Open an exchange on the client's pre-installed session to the device.
async fn initiate_exchange<'a>(client: &'a Matter<'a>) -> Result<Exchange<'a>, ScError> {
    Exchange::initiate(
        client,
        test_only_crypto(),
        NonZeroU8::new(1).unwrap(),
        DEVICE_NODE_ID,
    )
    .await
}

/// Send the test's input over `exchange` and validate the reply.
async fn run_im_test<T: E2eTest>(exchange: &mut Exchange<'_>, test: &T) -> Result<(), Error> {
    exchange
        .send_with(|_, wb| {
            let meta = test.fill_input(wb)?;

            Ok::<_, Error>(Some(meta))
        })
        .await?;

    let rx = exchange.recv().await?;
    test.validate_result(rx.meta(), rx.payload())?;

    Ok(())
}

/// Number of Interaction Model requests `im_interactions` sends
/// (and the number of responses it expects).
const IM_INTERACTIONS: u32 = 5;

/// A read, a write, an invoke and a subscribe (which is a request plus
/// a status response), all on one exchange.
/// Read `Att1` of the echo cluster on endpoint 0 over `exchange` and check
/// the reported value.
async fn read_att1(exchange: &mut Exchange<'_>) -> Result<(), Error> {
    let ep0_att1 = GenericPath::new(
        Some(0),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::Att1 as u32),
    );
    let read_input = [AttrPath::from_gp(&ep0_att1)];
    let read_expected = [attr_data_path!(ep0_att1, Some(&0x1234u16))];

    run_im_test(exchange, &TLVTest::read_attrs(&read_input, &read_expected)).await?;

    Ok(exchange.acknowledge().await?)
}

/// One lossless request/response before the loss policy is switched on.
///
/// The first message a session receives seeds its replay window with every
/// counter below it marked as already seen. The device stamps a response
/// with its counter when the response is encoded, but a standalone ack for
/// a duplicate of the request can be encoded later and still leave first;
/// on a window seeded by that ack the response would then be discarded as a
/// duplicate. A completed exchange leaves the window with real history, so
/// out-of-order counters are judged by the window bits from then on.
async fn warm_up(client: &Matter<'_>) -> Result<(), Error> {
    let mut exchange = initiate_exchange(client).await?;

    info!("=== Warm-up read ===");
    read_att1(&mut exchange).await
}

/// Run one Interaction Model transaction of each kind against the device.
///
/// Every transaction opens an exchange of its own, as Matter clients do: the
/// responder side of an exchange lingers until the ack of its last message
/// arrives, and if that ack is lost, a follow-up request reusing the exchange
/// ID would reach the device as a piggybacked ack for the old exchange rather
/// than as a new request.
async fn im_interactions(client: &Matter<'_>) -> Result<(), Error> {
    let ep0_att1 = GenericPath::new(
        Some(0),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::Att1 as u32),
    );
    let read_input = [AttrPath::from_gp(&ep0_att1)];
    let read_expected = [attr_data_path!(ep0_att1, Some(&0x1234u16))];

    info!("=== Read ===");
    let mut exchange = initiate_exchange(client).await?;
    read_att1(&mut exchange).await?;

    // Write
    let ep0_att_write = GenericPath::new(
        Some(0),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );
    let write_value = 10u16;
    let write_input = [TestAttrData::new(
        None,
        AttrPath::from_gp(&ep0_att_write),
        &write_value as _,
    )];
    let write_expected = [AttrStatus::from_gp(
        &ep0_att_write,
        ImStatusCode::Success,
        None,
    )];

    info!("=== Write ===");
    let mut exchange = initiate_exchange(client).await?;
    run_im_test(
        &mut exchange,
        &TLVTest::write_attrs(&write_input, &write_expected),
    )
    .await?;
    exchange.acknowledge().await?;

    // Invoke
    let invoke_input = [echo_req!(0, 5).with_command_ref(0)];
    let invoke_expected = [echo_resp!(0, 10).with_command_ref(0)];

    info!("=== Invoke ===");
    let mut exchange = initiate_exchange(client).await?;
    run_im_test(
        &mut exchange,
        &TLVTest::inv_cmds(&invoke_input, &invoke_expected),
    )
    .await?;
    exchange.acknowledge().await?;

    // Subscribe: the primed report, then the status response that
    // completes the subscription.
    info!("=== Subscribe ===");
    let mut exchange = initiate_exchange(client).await?;
    run_im_test(
        &mut exchange,
        &TLVTest::subscribe(
            TestSubscribeReq {
                min_int_floor: 0,
                max_int_ceil: 1,
                ..TestSubscribeReq::reqs(&read_input)
            },
            TestReportDataMsg {
                subscription_id: Some(1),
                attr_reports: Some(&read_expected),
                ..Default::default()
            },
            ReplyProcessor::remove_attr_dataver,
        ),
    )
    .await?;
    exchange.acknowledge().await?;

    run_im_test(
        &mut exchange,
        &TLVTest::subscribe_final(
            StatusResp::default(),
            SubscribeResp::new(1, 40),
            ReplyProcessor::none,
        ),
    )
    .await?;
    exchange.acknowledge().await?;

    Ok(())
}

/// Run `im_interactions` against the e2e Interaction Model handler over a
/// link with the given loss policies. Returns the per-direction link
/// statistics and the Interaction Model message counters of the device
/// and the client, as `(device, client)` pairs.
fn run_im_scenario(
    device_mode: LossMode,
    client_mode: LossMode,
) -> (
    (LinkStats, LinkStats),
    (
        rs_matter::transport::MessageCounters,
        rs_matter::transport::MessageCounters,
    ),
) {
    let device = new_matter();
    let client = new_matter();

    install_session(&device, DEVICE_NODE_ID, CLIENT_NODE_ID);
    install_session(&client, CLIENT_NODE_ID, DEVICE_NODE_ID);
    add_admin_acl(&device);

    let crypto = test_only_crypto();
    let buffers: MatterBuffers = MatterBuffers::new();
    let state = InteractionModelState::<3, 0>::new();

    let mut rand = crypto.rand().unwrap();
    let on_off_handler = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        1,
        rs_matter::persist::VENDOR_KEYS_START + 0x10,
        TestOnOffDeviceLogic::new(false),
    );
    let handler = E2eTestHandler::new(&device, rand, on_off_handler);

    let kv = device.kv(DummyKvBlobStore);
    let dm = InteractionModel::new(&device, &crypto, &buffers, &handler, &kv, &state);
    let responder = Responder::new_default(&dm);

    let device_stats = LinkStats::new(DEVICE_NODE_ID);
    let client_stats = LinkStats::new(CLIENT_NODE_ID);

    let (device_before, client_before) = futures_lite::future::block_on(run_link(
        &device,
        &client,
        (LossMode::Reliable, &device_stats),
        (LossMode::Reliable, &client_stats),
        async { select(responder.run::<4>(), dm.run()).coalesce().await },
        async {
            warm_up(&client).await?;

            device_stats.reset_counts();
            client_stats.reset_counts();
            device_stats.mode.set(device_mode);
            client_stats.mode.set(client_mode);

            let before = (device.transport().counters(), client.transport().counters());

            im_interactions(&client).await?;

            // Let packets still in the pipe (a duplicate, a standalone ack)
            // reach the other side before the link is torn down.
            Timer::after(Duration::from_millis(300)).await;

            Ok(before)
        },
    ))
    .unwrap();

    let device_after = device.transport().counters();
    let client_after = client.transport().counters();

    let delta = |before: rs_matter::transport::MessageCounters,
                 after: rs_matter::transport::MessageCounters| {
        rs_matter::transport::MessageCounters {
            im_sent: after.im_sent - before.im_sent,
            im_received: after.im_received - before.im_received,
        }
    };

    (
        (device_stats, client_stats),
        (
            delta(device_before, device_after),
            delta(client_before, client_after),
        ),
    )
}

fn spawn_with_large_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

/// A link half that only counts packets.
///
/// Unlike [`LossySend`] it does not decode headers: a raw count is all the
/// scenario below needs.
struct CountingSend<'a, const N: usize> {
    pipe: Sender<'a, MatterRawMutex, storage::Vec<u8, N>>,
    count: &'a Cell<u32>,
}

impl<const N: usize> NetworkSend for CountingSend<'_, N> {
    async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), NetworkError> {
        self.count.set(self.count.get() + 1);

        let mut slot = self.pipe.send().await;
        slot.clear();
        slot.extend_from_slice(data).unwrap();
        slot.send_done();

        Ok(())
    }
}

/// Two nodes where only one still believes a session exists, as after the
/// other one rebooted.
///
/// The node without the session cannot authenticate anything sent on it, and
/// the protocol defines no reply, so it stays silent. The node with the stale
/// session learns nothing until its retransmissions run out; it then marks
/// the session defunct, so the next attempt establishes a fresh one.
#[test]
fn message_on_a_session_the_peer_does_not_have_goes_unanswered() {
    init_env_logger();

    spawn_with_large_stack(|| {
        let device = new_matter();
        let client = new_matter();

        // Only the client believes the session exists.
        install_session(&client, CLIENT_NODE_ID, DEVICE_NODE_ID);

        let device_count = Cell::new(0u32);
        let client_count = Cell::new(0u32);

        let mut to_client_buf = [storage::Vec::new(); 1];
        let mut to_device_buf = [storage::Vec::new(); 1];

        let mut to_client = Pipe::<MAX_RX_PACKET_SIZE>::new(&mut to_client_buf);
        let mut to_device = Pipe::<MAX_TX_PACKET_SIZE>::new(&mut to_device_buf);

        let (device_send, client_recv) = to_client.split();
        let (client_send, device_recv) = to_device.split();

        let crypto = test_only_crypto();

        let result = futures_lite::future::block_on(async {
            let mut transports = pin!(select(
                device.run(
                    &crypto,
                    CountingSend {
                        pipe: device_send,
                        count: &device_count,
                    },
                    PipeRecv(device_recv),
                    NoNetwork,
                ),
                client.run(
                    &crypto,
                    CountingSend {
                        pipe: client_send,
                        count: &client_count,
                    },
                    PipeRecv(client_recv),
                    NoNetwork,
                ),
            )
            .coalesce());

            let mut flow = pin!(async {
                let mut exchange = initiate_exchange(&client).await?;
                read_att1(&mut exchange).await
            });

            match select(&mut transports, &mut flow).await {
                Either::First(r) => panic!("Transport exited prematurely: {r:?}"),
                Either::Second(result) => result,
            }
        });

        info!(
            "packets offered: device={} client={}",
            device_count.get(),
            client_count.get()
        );

        // The device answered nothing, not even an MRP ack...
        assert_eq!(
            device_count.get(),
            0,
            "the device answered on a session it does not have"
        );

        // ...so the read fails once the client's retransmissions run out...
        let err = result.expect_err("a read on a session the peer does not have must fail");
        assert_eq!(
            err.downcast_ref().map(TransportError::code),
            Some(TransportErrorCode::TxTimeout),
            "unexpected failure: {err:?}"
        );
        assert!(client_count.get() > 1, "the client never retransmitted");

        // ...and the stale session is defunct, so the next attempt establishes a
        // new one.
        assert!(
            client.with_state(|state| state
                .sessions
                .iter()
                .any(|sess| sess.get_peer_node_id() == Some(DEVICE_NODE_ID) && sess.is_defunct())),
            "the stale session was not marked defunct"
        );
    });
}

/// The device's answer to a request is received, but none of the client's
/// acks of it reach the device, so the device runs out of retransmissions on
/// a session that is perfectly fine on the client's side.
///
/// Nothing tells the client that anything went wrong, so it keeps sending its
/// requests on that session. The device must still answer them: a peer whose
/// acks were lost is not a removed fabric, and the first authenticated message
/// it sends shows that the session should still be in sync.
#[test]
fn session_survives_lost_acks_of_a_response() {
    init_env_logger();

    spawn_with_large_stack(|| {
        let device = new_matter();
        let client = new_matter();

        install_session(&device, DEVICE_NODE_ID, CLIENT_NODE_ID);
        install_session(&client, CLIENT_NODE_ID, DEVICE_NODE_ID);
        add_admin_acl(&device);

        let crypto = test_only_crypto();
        let buffers: MatterBuffers = MatterBuffers::new();
        let state = InteractionModelState::<3, 0>::new();

        let mut rand = crypto.rand().unwrap();
        let on_off_handler = on_off::OnOffHandler::new_standalone(
            Dataver::new_rand(&mut rand),
            1,
            rs_matter::persist::VENDOR_KEYS_START + 0x10,
            TestOnOffDeviceLogic::new(false),
        );
        let handler = E2eTestHandler::new(&device, rand, on_off_handler);

        let kv = device.kv(DummyKvBlobStore);
        let dm = InteractionModel::new(&device, &crypto, &buffers, &handler, &kv, &state);
        let responder = Responder::new_default(&dm);

        let device_stats = LinkStats::new(DEVICE_NODE_ID);
        let client_stats = LinkStats::new(CLIENT_NODE_ID);

        let result = futures_lite::future::block_on(run_link(
            &device,
            &client,
            (LossMode::Reliable, &device_stats),
            (LossMode::Reliable, &client_stats),
            async { select(responder.run::<4>(), dm.run()).coalesce().await },
            async {
                warm_up(&client).await?;

                // Wait until `warm_up` has settled (no open exchanges on the device),
                // otherwise the LossMode set below could drop queued acks.
                while device
                    .with_state(|state| state.sessions.iter().any(|sess| sess.has_exchanges()))
                {
                    Timer::after(Duration::from_millis(10)).await;
                }

                info!("=== Read whose response is never acknowledged ===");
                client_stats.mode.set(LossMode::DropStandaloneAcks);
                let mut exchange = initiate_exchange(&client).await?;
                read_att1(&mut exchange).await?;

                // Wait until the device gives up on its response; bounded, so
                // that a regression fails the test instead of hanging it.
                let mut waited_ms = 0;
                while !device.with_state(|state| {
                    state.sessions.iter().any(|sess| {
                        sess.get_peer_node_id() == Some(CLIENT_NODE_ID) && sess.is_defunct()
                    })
                }) {
                    assert!(
                        waited_ms < 30_000,
                        "the device never marked its session to the client defunct"
                    );
                    Timer::after(Duration::from_millis(10)).await;
                    waited_ms += 10;
                }

                info!("=== Read on the same session once the link is back ===");
                client_stats.mode.set(LossMode::Reliable);
                let mut exchange = initiate_exchange(&client).await?;
                read_att1(&mut exchange).await
            },
        ));

        info!(
            "Device link: offered={} retrans={}; client link: offered={} dropped={}",
            device_stats.offered.get(),
            device_stats.retransmissions.get(),
            client_stats.offered.get(),
            client_stats.dropped.get(),
        );

        assert!(
            device_stats.retransmissions.get() > 0,
            "the device never retransmitted its unacknowledged report"
        );

        result.expect("the device refused a request on a session whose peer had only lost acks");

        assert!(
            device.with_state(|state| state
                .sessions
                .iter()
                .all(|sess| !sess.is_defunct() && !sess.is_expired())),
            "the request did not revive the session"
        );
    });
}

/// Every third packet is lost in both directions: all four interaction
/// types still complete, and the link statistics show that the loss was
/// recovered through retransmissions.
#[test]
fn test_drop_every_third_packet() {
    init_env_logger();

    spawn_with_large_stack(|| {
        let ((device, client), (device_ctrs, client_ctrs)) =
            run_im_scenario(LossMode::DropEveryNth(3), LossMode::DropEveryNth(3));

        info!(
            "Device link: offered={} dropped={} retrans={} acks={}; client link: offered={} dropped={} retrans={} acks={}",
            device.offered.get(),
            device.dropped.get(),
            device.retransmissions.get(),
            device.standalone_acks.get(),
            client.offered.get(),
            client.dropped.get(),
            client.retransmissions.get(),
            client.standalone_acks.get(),
        );

        assert!(
            device.dropped.get() >= 1,
            "no packet was dropped on the device side"
        );
        assert!(
            client.dropped.get() >= 1,
            "no packet was dropped on the client side"
        );
        assert!(
            device.retransmissions.get() + client.retransmissions.get() >= 1,
            "the loss should have been recovered through at least one retransmission"
        );

        // Every request was processed exactly once and answered exactly once,
        // no matter how many times it had to be sent.
        assert_eq!(device_ctrs.im_received, IM_INTERACTIONS);
        assert_eq!(device_ctrs.im_sent, IM_INTERACTIONS);
        assert_eq!(client_ctrs.im_received, IM_INTERACTIONS);
    });
}

/// Every packet is delivered twice in both directions: the duplicates are
/// absorbed by the message-counter window, so each request is processed
/// and answered exactly once, and the client sees exactly one response per
/// request.
#[test]
fn test_duplicate_every_packet() {
    init_env_logger();

    spawn_with_large_stack(|| {
        let ((device, client), (device_ctrs, client_ctrs)) =
            run_im_scenario(LossMode::DuplicateAll, LossMode::DuplicateAll);

        info!(
            "Device link: offered={} delivered={} unique={} im={}; client link: offered={} delivered={} unique={} im={}",
            device.offered.get(),
            device.delivered.get(),
            device.unique(),
            device.im_messages.get(),
            client.offered.get(),
            client.delivered.get(),
            client.unique(),
            client.im_messages.get(),
        );

        // The wrapper really did put every packet on the wire twice...
        assert_eq!(device.delivered.get(), 2 * device.offered.get());
        assert_eq!(client.delivered.get(), 2 * client.offered.get());
        assert!(client.im_messages.get() >= IM_INTERACTIONS);

        // ...yet the device processed each request once and answered it once...
        assert_eq!(device_ctrs.im_received, IM_INTERACTIONS);
        assert_eq!(device_ctrs.im_sent, IM_INTERACTIONS);

        // ...and the client received exactly one response per request.
        assert_eq!(client_ctrs.im_received, IM_INTERACTIONS);
    });
}

/// An exchange handler which reads the incoming message and then drops the
/// exchange without ever answering.
struct SilentHandler;

impl ExchangeHandler for SilentHandler {
    async fn handle(&self, mut exchange: Exchange<'_>) -> Result<(), TransportError> {
        exchange.recv().await?;

        Ok(())
    }
}

/// A reliable message with no application reply: the device transport
/// acknowledges it with a standalone ack. The client's send completes with
/// nothing pending, the only packet the device ever sent is that ack, and no
/// application message reaches the client.
#[test]
fn test_standalone_ack_for_unanswered_message() {
    init_env_logger();

    spawn_with_large_stack(|| {
        let device = new_matter();
        let client = new_matter();

        install_session(&device, DEVICE_NODE_ID, CLIENT_NODE_ID);
        install_session(&client, CLIENT_NODE_ID, DEVICE_NODE_ID);

        let responder = Responder::new("silent", SilentHandler, &device, 0);

        let device_stats = LinkStats::new(DEVICE_NODE_ID);
        let client_stats = LinkStats::new(CLIENT_NODE_ID);

        let client_before = client.transport().counters();

        futures_lite::future::block_on(run_link(
            &device,
            &client,
            (LossMode::Reliable, &device_stats),
            (LossMode::Reliable, &client_stats),
            responder.run::<4>(),
            async {
                let mut exchange = initiate_exchange(&client).await?;

                // `send` only completes once the peer acknowledged the message
                // (or the retransmissions ran out, which is an error).
                exchange
                    .send(
                        MessageMeta::new(
                            PROTO_ID_INTERACTION_MODEL,
                            OpCode::ReadRequest as u8,
                            true,
                        ),
                        &[0x15, 0x18], // An empty TLV structure
                    )
                    .await?;

                assert!(
                    !exchange.pending_retrans()?,
                    "the message must have been acknowledged"
                );

                // Nothing else arrives on the exchange.
                {
                    let mut recv = pin!(exchange.recv());
                    let mut timeout = pin!(Timer::after(Duration::from_millis(500)));

                    if let Either::First(rx) = select(&mut recv, &mut timeout).await {
                        panic!(
                            "Unexpected message on the exchange: {:?}",
                            rx.map(|rx| rx.meta())
                        );
                    }
                }

                Ok(())
            },
        ))
        .unwrap();

        let client_after = client.transport().counters();

        assert_eq!(
            device_stats.offered.get(),
            1,
            "the device should have sent exactly one packet"
        );
        assert_eq!(
            device_stats.standalone_acks.get(),
            1,
            "the device's only packet should be a standalone ack"
        );
        assert_eq!(
            client_stats.retransmissions.get(),
            0,
            "the ack should have arrived before the first retransmission"
        );
        assert_eq!(
            client_after.im_received - client_before.im_received,
            0,
            "no application message should have reached the client"
        );
    });
}

/// An exchange handler which answers the request with a reliable message, and so
/// stays busy until the peer acknowledges the answer.
struct AnsweringHandler;

impl ExchangeHandler for AnsweringHandler {
    async fn handle(&self, mut exchange: Exchange<'_>) -> Result<(), TransportError> {
        exchange.recv().await?;

        exchange
            .send(
                MessageMeta::new(
                    PROTO_ID_INTERACTION_MODEL,
                    OpCode::StatusResponse as u8,
                    true,
                ),
                &[0x15, 0x18], // An empty TLV structure
            )
            .await?;

        Ok(())
    }
}

/// More concurrent requests than the device has handlers. A request which no handler
/// waits for is dropped without an ack, and the client retransmits it. It does not hold
/// up the client's acks, which the busy handler waits for, so every request is answered
/// well before the device's accept timeout of one second.
#[test]
fn test_requests_beyond_the_handlers_are_retransmitted() {
    const REQUESTS: usize = 4;

    init_env_logger();

    spawn_with_large_stack(|| {
        let device = new_matter();
        let client = new_matter();

        install_session(&device, DEVICE_NODE_ID, CLIENT_NODE_ID);
        install_session(&client, CLIENT_NODE_ID, DEVICE_NODE_ID);

        let responder = Responder::new("answering", AnsweringHandler, &device, 0);

        let device_stats = LinkStats::new(DEVICE_NODE_ID);
        let client_stats = LinkStats::new(CLIENT_NODE_ID);

        let request = || async {
            let mut exchange = initiate_exchange(&client).await?;

            exchange
                .send(
                    MessageMeta::new(PROTO_ID_INTERACTION_MODEL, OpCode::ReadRequest as u8, true),
                    &[0x15, 0x18], // An empty TLV structure
                )
                .await?;

            let opcode = exchange.recv().await?.meta().proto_opcode;
            assert_eq!(opcode, OpCode::StatusResponse as u8);

            Ok(exchange.acknowledge().await?)
        };

        let start = Instant::now();

        futures_lite::future::block_on(run_link(
            &device,
            &client,
            (LossMode::Reliable, &device_stats),
            (LossMode::Reliable, &client_stats),
            responder.run::<1>(),
            async {
                let results =
                    join_array(core::array::from_fn::<_, REQUESTS, _>(|_| request())).await;

                results.into_iter().collect::<Result<(), Error>>()
            },
        ))
        .unwrap();

        let elapsed = start.elapsed();
        info!("All requests answered after {} ms", elapsed.as_millis());

        assert!(
            elapsed < Duration::from_millis(1000),
            "a request waited for the accept timeout"
        );
        assert!(
            client_stats.retransmissions.get() > 0,
            "the requests beyond the handler should have been retransmitted"
        );
    });
}

/// The devices of `test_simultaneous_reports_of_many_devices`: as many as the
/// controller's default session table holds.
const DEVICES: usize = 16;

/// The exchange handlers of the controller: the defaults of `rs-matter-stack`.
const HANDLERS: usize = 4;
/// The busy exchange handlers of the controller: the defaults of `rs-matter-stack`.
const BUSY_HANDLERS: usize = 2;

/// How long the devices may take to get all their reports answered.
const REPORTS_TIMEOUT_SECS: u64 = 5;

/// The datagrams which a node's network holds before it drops more, as a full UDP
/// socket buffer does.
const INBOX_SIZE: usize = 32;

/// The address of the controller of `test_simultaneous_reports_of_many_devices`.
const CONTROLLER_ADDR: Address = Address::Udp(SocketAddr::V4(SocketAddrV4::new(
    Ipv4Addr::new(10, 0, 0, 100),
    MATTER_PORT,
)));

/// A datagram and its sender.
type Datagram = (Address, storage::Vec<u8, MAX_RX_PACKET_SIZE>);

/// The datagrams a node has received and not read yet.
type Inbox = ChannelQueue<MatterRawMutex, Datagram, INBOX_SIZE>;

/// The address of device `index`.
fn device_addr(index: usize) -> Address {
    Address::Udp(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(10, 0, 0, index as u8 + 1),
        MATTER_PORT,
    )))
}

/// Deliver `data` from `from` to `inbox`, unless the inbox is full.
fn post(inbox: &Inbox, from: Address, data: &[u8]) {
    let mut datagram = storage::Vec::new();
    datagram.extend_from_slice(data).unwrap();

    // Dropped if the inbox is full
    let _ = inbox.try_send((from, datagram));
}

/// The receiving end of a node: its inbox.
struct InboxRecv<'a>(&'a Inbox);

impl NetworkReceive for InboxRecv<'_> {
    async fn wait_available(&mut self) -> Result<(), NetworkError> {
        self.0.ready_to_receive().await;

        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        let (from, datagram) = self.0.receive().await;

        buffer[..datagram.len()].copy_from_slice(&datagram);

        Ok((datagram.len(), from))
    }
}

/// The sending end of the controller: into the inbox of the device at the address.
struct ToDevices<'a>(&'a [Inbox; DEVICES]);

impl NetworkSend for ToDevices<'_> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), NetworkError> {
        let index = (0..DEVICES)
            .find(|&index| device_addr(index) == addr)
            .unwrap();

        post(&self.0[index], CONTROLLER_ADDR, data);

        Ok(())
    }
}

/// The sending end of a device: into the inbox of the controller.
struct ToController<'a> {
    inbox: &'a Inbox,
    from: Address,
}

impl NetworkSend for ToController<'_> {
    async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), NetworkError> {
        post(self.inbox, self.from, data);

        Ok(())
    }
}

/// A report handler which takes every report.
struct AcceptReports;

impl ReportDataHandler for AcceptReports {
    async fn handle_report(
        &self,
        _ctx: impl ReportContext,
        _report: &ReportDataResp<'_>,
    ) -> Result<(), DmError> {
        Ok(())
    }
}

/// Send an empty report of `subscription_id`, as a keep-alive, from `device` to the
/// controller, and return the status the controller answers it with.
async fn report(device: &Matter<'_>, subscription_id: u32) -> Result<ImStatusCode, Error> {
    let mut exchange = Exchange::initiate(
        device,
        test_only_crypto(),
        NonZeroU8::new(1).unwrap(),
        CLIENT_NODE_ID,
    )
    .await?;

    let mut buf = [0; 64];
    let mut wb = WriteBuf::new(&mut buf);

    TestReportDataMsg {
        subscription_id: Some(subscription_id),
        ..TestReportDataMsg::new()
    }
    .test_to_tlv(&TLVTag::Anonymous, &mut wb)?;

    exchange
        .send(
            MessageMeta::new(PROTO_ID_INTERACTION_MODEL, OpCode::ReportData as u8, true),
            wb.as_slice(),
        )
        .await?;

    let status = {
        let rx = exchange.recv().await?;
        assert_eq!(rx.meta().proto_opcode, OpCode::StatusResponse as u8);

        StatusResp::from_tlv(&TLVElement::new(rx.payload()))?.status
    };

    exchange.acknowledge().await?;

    Ok(status)
}

/// The devices of a controller report all at once, as their keep-alives do when their
/// subscriptions were made together (#721). The controller has the default number of
/// handlers, fewer than the devices. A busy handler waits for the ack of its
/// StatusResponse, and the reports beyond the handlers must not hold up these acks: they
/// are dropped without an ack, and the devices retransmit them. Every report is then
/// answered with Success before its device gives up.
#[test]
fn test_simultaneous_reports_of_many_devices() {
    init_env_logger();

    spawn_with_large_stack(|| {
        let controller = new_matter();
        let devices: Vec<Matter<'static>> = (0..DEVICES).map(|_| new_matter()).collect();

        controller.reset_transport().unwrap();

        for (index, device) in devices.iter().enumerate() {
            let sess_id = index as u16 + 1;
            let device_nodeid = DEVICE_NODE_ID + index as u64;

            add_session(
                &controller,
                CLIENT_NODE_ID,
                device_nodeid,
                sess_id,
                device_addr(index),
            );

            device.reset_transport().unwrap();
            add_session(
                device,
                device_nodeid,
                CLIENT_NODE_ID,
                sess_id,
                CONTROLLER_ADDR,
            );
        }

        let crypto = test_only_crypto();
        let buffers: MatterBuffers = MatterBuffers::new();
        let state = InteractionModelState::<3, 0>::new();

        let mut rand = crypto.rand().unwrap();
        let on_off_handler = on_off::OnOffHandler::new_standalone(
            Dataver::new_rand(&mut rand),
            1,
            rs_matter::persist::VENDOR_KEYS_START + 0x10,
            TestOnOffDeviceLogic::new(false),
        );
        let handler = E2eTestHandler::new(&controller, rand, on_off_handler);

        let kv = controller.kv(DummyKvBlobStore);
        let im = InteractionModel::new_with_reports(
            &controller,
            &crypto,
            &buffers,
            &handler,
            &kv,
            AcceptReports,
            &state,
        );
        let responder = DefaultResponder::new(&im);

        let controller_inbox = Inbox::new();
        let device_inboxes: [Inbox; DEVICES] = [const { Inbox::new() }; DEVICES];

        let start = Instant::now();

        let statuses = futures_lite::future::block_on(async {
            let controller_run = controller.run(
                &crypto,
                ToDevices(&device_inboxes),
                InboxRecv(&controller_inbox),
                NoNetwork,
            );
            let devices_run = join_array(core::array::from_fn::<_, DEVICES, _>(|index| {
                devices[index].run(
                    &crypto,
                    ToController {
                        inbox: &controller_inbox,
                        from: device_addr(index),
                    },
                    InboxRecv(&device_inboxes[index]),
                    NoNetwork,
                )
            }));
            let respond = select(responder.run::<HANDLERS, BUSY_HANDLERS>(), im.run()).coalesce();

            let mut nodes = pin!(select3(controller_run, devices_run, respond));
            let mut reports = pin!(join_array(core::array::from_fn::<_, DEVICES, _>(|index| {
                report(&devices[index], index as u32)
            })));
            let mut timeout = pin!(Timer::after(Duration::from_secs(REPORTS_TIMEOUT_SECS)));

            match select3(&mut nodes, &mut reports, &mut timeout).await {
                Either3::First(_) => panic!("A node or the responder exited prematurely"),
                Either3::Second(statuses) => statuses,
                Either3::Third(_) => {
                    panic!("Not every report was answered within {REPORTS_TIMEOUT_SECS}s")
                }
            }
        });

        info!("The reports ended after {} ms", start.elapsed().as_millis());

        let failed = statuses
            .iter()
            .enumerate()
            .filter(|(_, status)| !matches!(status, Ok(ImStatusCode::Success)))
            .collect::<Vec<_>>();

        assert!(
            failed.is_empty(),
            "{} of {DEVICES} reports failed: {failed:?}",
            failed.len()
        );
    });
}

/// An exchange handler which acknowledges the request and flushes the ack, then
/// blocks the executor (as slow crypto does) and only then answers.
struct SlowHandler;

impl ExchangeHandler for SlowHandler {
    async fn handle(&self, mut exchange: Exchange<'_>) -> Result<(), TransportError> {
        exchange.recv_fetch().await?;
        exchange.acknowledge().await?;
        exchange.flush().await?;

        std::thread::sleep(std::time::Duration::from_millis(SLOW_HANDLER_BLOCK_MS));

        exchange
            .send(
                MessageMeta::new(
                    PROTO_ID_INTERACTION_MODEL,
                    OpCode::StatusResponse as u8,
                    true,
                ),
                &[0x15, 0x18], // An empty TLV structure
            )
            .await?;

        Ok(())
    }
}

/// The flushed ack reaches the client before the device blocks
/// the executor, so the client does not retransmit its request, although its
/// retransmission timer expires long before the reply is sent.
#[test]
fn test_flushed_ack_prevents_retransmission() {
    init_env_logger();

    spawn_with_large_stack(|| {
        let device = new_matter();
        let client = new_matter();

        install_session(&device, DEVICE_NODE_ID, CLIENT_NODE_ID);
        install_session(&client, CLIENT_NODE_ID, DEVICE_NODE_ID);

        let responder = Responder::new("slow", SlowHandler, &device, 0);

        let device_stats = LinkStats::new(DEVICE_NODE_ID);
        let client_stats = LinkStats::new(CLIENT_NODE_ID);

        futures_lite::future::block_on(run_link(
            &device,
            &client,
            (LossMode::Reliable, &device_stats),
            (LossMode::Reliable, &client_stats),
            responder.run::<4>(),
            async {
                let mut exchange = initiate_exchange(&client).await?;

                exchange
                    .send(
                        MessageMeta::new(
                            PROTO_ID_INTERACTION_MODEL,
                            OpCode::ReadRequest as u8,
                            true,
                        ),
                        &[0x15, 0x18], // An empty TLV structure
                    )
                    .await?;

                let rx = exchange.recv().await?;
                assert_eq!(rx.meta().proto_opcode, OpCode::StatusResponse as u8);

                Ok(())
            },
        ))
        .unwrap();

        assert_eq!(
            client_stats.retransmissions.get(),
            0,
            "the flushed ack should have stopped the client's retransmissions"
        );
        assert_eq!(
            device_stats.standalone_acks.get(),
            1,
            "the device should have acknowledged the request on its own"
        );
    });
}

/// A reliable message that never reaches the peer fails at the sender with
/// `TxTimeout` once the maximum number of transmissions is exhausted.
#[test]
fn test_send_fails_after_max_transmissions() {
    init_env_logger();

    // The number of times the transport puts a reliable message on the wire
    // before giving up: the initial transmission plus the five retransmissions
    // of the MRP backoff ladder.
    const MAX_TRANSMISSIONS: u32 = 6;

    spawn_with_large_stack(|| {
        let device = new_matter();
        let client = new_matter();

        install_session(&device, DEVICE_NODE_ID, CLIENT_NODE_ID);
        install_session(&client, CLIENT_NODE_ID, DEVICE_NODE_ID);

        let responder = Responder::new("silent", SilentHandler, &device, 0);

        let device_stats = LinkStats::new(DEVICE_NODE_ID);
        let client_stats = LinkStats::new(CLIENT_NODE_ID);

        futures_lite::future::block_on(run_link(
            &device,
            &client,
            (LossMode::Reliable, &device_stats),
            (LossMode::DropAll, &client_stats),
            responder.run::<4>(),
            async {
                let mut exchange = initiate_exchange(&client).await?;

                let result = exchange
                    .send(
                        MessageMeta::new(
                            PROTO_ID_INTERACTION_MODEL,
                            OpCode::ReadRequest as u8,
                            true,
                        ),
                        &[0x15, 0x18], // An empty TLV structure
                    )
                    .await;

                let err = result.expect_err("sending into a black hole should fail");
                assert_eq!(err.code(), TransportErrorCode::TxTimeout);

                Ok(())
            },
        ))
        .unwrap();

        assert_eq!(client_stats.offered.get(), MAX_TRANSMISSIONS);
        assert_eq!(
            client_stats.unique(),
            1,
            "all transmissions carry the same message"
        );
        assert_eq!(client_stats.retransmissions.get(), MAX_TRANSMISSIONS - 1);
        assert_eq!(client_stats.dropped.get(), MAX_TRANSMISSIONS);
        assert_eq!(
            device_stats.offered.get(),
            0,
            "the device never saw the message, so it had nothing to send"
        );
    });
}
