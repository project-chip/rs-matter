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

//! A node run by the stack subscribes to another node and hears its reports through
//! the handler given with `Options::reports`; without it, they are disowned, and the
//! publisher drops the subscription.
//!
//! The stack runs over an in-memory network to a plain `InteractionModel` serving a
//! temperature, with a session set up on both ends (no commissioning).

use core::future::{pending, ready, Future};
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use core::num::NonZeroU8;

use std::collections::VecDeque;
use std::sync::Mutex;

use rs_matter_crypto::{test_only_crypto, Crypto as _};
use rs_matter_dm::clusters::decl::temperature_measurement::{self, AttributeId};
use rs_matter_dm::clusters::gen_diag::{InterfaceTypeEnum, NetifDiag, NetifInfo};
use rs_matter_dm::endpoints::ROOT_ENDPOINT_ID;
use rs_matter_dm::networks::eth::EthNetwork;
use rs_matter_dm::networks::NetChangeNotif;
use rs_matter_dm_core::persist::MemKvBlobStore;
use rs_matter_dm_core::{
    Async, AttrChangeNotifier, Cluster, Dataver, EmptyHandler, Endpoint, Node, Privilege,
    ReadContext,
};
use rs_matter_dm_core::{DmError, RunError};
use rs_matter_im::encoding::ReportDataResp;
use rs_matter_im::{
    AttrPath, AttrResp, GenericPath, ImClient, InteractionModel, InteractionModelState,
    ReportContext, ReportDataHandler, SubscribeOutcome, TxOutcome,
};
use rs_matter_node::acl::{AclEntry, AuthMode};
use rs_matter_node::Matter;
use rs_matter_node_core::test_device::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter_respond::DefaultResponder;
use rs_matter_sc::ExchangeInitiator as _;
use rs_matter_stack::eth::PreexistingEthernet;
use rs_matter_stack::mdns::Mdns;
use rs_matter_stack::net::{NetSocket, NetStack};
use rs_matter_stack::{MatterStack, Options};
use rs_matter_tlv::{FromTLV, Nullable};
use rs_matter_transport::exchange::Exchange;
use rs_matter_transport::network::{Address, NetworkError, NetworkReceive, NetworkSend, NoNetwork};
use rs_matter_transport::session::{NocCatIds, ReservedSession, SessionMode};
use rs_matter_transport::MatterBuffers;
use rs_matter_utils::futures::{select, select3, Coalesce, Either};
use rs_matter_utils::init::InitMaybeUninit;
use rs_matter_utils::sync::{MaybeSend, Notification};
use rs_matter_utils::timers::{Duration, Timer};

const BUMP_SIZE: usize = 64 * 1024;

const CLIENT_NODE_ID: u64 = 0x11;
const SERVER_NODE_ID: u64 = 0x22;
const PEER_ADDR: Address =
    Address::Udp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));

/// The server's temperature, on this endpoint.
const SENSOR_ENDPOINT: u16 = 1;

const TEMPERATURE: Cluster<'static> = temperature_measurement::FULL_CLUSTER;

#[test]
fn a_stack_node_hears_the_reports_of_its_subscription() {
    let outcome = subscribe(true);
    // The second change is reported only if the publisher kept the subscription after the first.
    assert_eq!(outcome.heard, Some(2310));
    assert_eq!(
        outcome.subscriptions, 1,
        "the publisher dropped the subscription"
    );
}

#[test]
fn without_a_report_handler_the_publisher_drops_the_subscription() {
    let outcome = subscribe(false);
    assert_eq!(
        outcome.subscriptions, 0,
        "the publisher kept the subscription"
    );
}

/// What the stack node heard, and how many subscriptions the server kept.
struct Outcome {
    heard: Option<i16>,
    subscriptions: usize,
}

/// Run the stack node with or without `Options::reports`, subscribe it to the server's
/// temperature, and change it to 22.30 (and, with the handler, to 23.10 once that is heard).
fn subscribe(with_handler: bool) -> Outcome {
    on_big_stack(move || {
        let crypto = test_only_crypto();
        let to_server = Pipe::default();
        let to_client = Pipe::default();
        let sensor = Sensor::new(2150);
        let heard = Heard::default();

        // ---- The server: a plain InteractionModel serving a temperature ----
        let server = Matter::new(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
        add_fabric(&server, CLIENT_NODE_ID);
        let server_buffers: MatterBuffers = MatterBuffers::new();
        let server_state = InteractionModelState::<3, 0>::new();
        let server_kv = server.kv(MemKvBlobStore::new());
        const SERVER_NODE: Node = Node {
            endpoints: &[Endpoint::new(SENSOR_ENDPOINT, &[], &[TEMPERATURE])],
        };
        let server_handler = EmptyHandler.chain(
            |e, c| e == SENSOR_ENDPOINT && c == TEMPERATURE.id,
            Async(temperature_measurement::HandlerAdaptor(&sensor)),
        );
        let server_im = InteractionModel::new(
            &server,
            &crypto,
            &server_buffers,
            (SERVER_NODE, server_handler),
            &server_kv,
            &server_state,
        );
        let server_responder = DefaultResponder::new(&server_im);

        // ---- The client: a stack node, on the other end of the pipes ----
        let stack = Box::leak(Box::new_uninit()).init_with(MatterStack::<
            BUMP_SIZE,
            EthNetwork<'static>,
        >::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));
        add_fabric(stack.matter(), SERVER_NODE_ID);
        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();
        let client_kv = stack.matter().kv(store);
        const CLIENT_NODE: Node = Node {
            endpoints: &[MatterStack::<0, EthNetwork<'static>>::eth_root_endpoint()],
        };
        let mut rand = crypto.weak_rand().unwrap();
        let client_handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(MatterStack::<0, EthNetwork<'static>>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );
        let net =
            PreexistingEthernet::new(PipeStack(&to_server, &to_client), FakeNetif, &(), NoMdns);
        let client = async {
            if with_handler {
                stack
                    .run_eth(
                        net,
                        &crypto,
                        (CLIENT_NODE, client_handler),
                        client_kv,
                        Options::new().reports(&heard),
                    )
                    .await
            } else {
                stack
                    .run_eth(
                        net,
                        &crypto,
                        (CLIENT_NODE, client_handler),
                        client_kv,
                        Options::new(),
                    )
                    .await
            }
        };

        // ---- The flow: once the stack runs, set up the session, subscribe, change ----
        let flow = async {
            // The stack resets its transport when it starts: the session comes after.
            Timer::after(Duration::from_millis(200)).await;
            add_session(&server, &crypto, SERVER_NODE_ID, CLIENT_NODE_ID);
            add_session(stack.matter(), &crypto, CLIENT_NODE_ID, SERVER_NODE_ID);

            let fab_idx = NonZeroU8::new(1).unwrap();
            let exchange = Exchange::initiate(stack.matter(), &crypto, fab_idx, SERVER_NODE_ID)
                .await
                .unwrap();
            let paths = [AttrPath::from_gp(&GenericPath::new(
                Some(SENSOR_ENDPOINT),
                Some(TEMPERATURE.id),
                Some(AttributeId::MeasuredValue as u32),
            ))];
            let mut sender = exchange.subscribe_sender().await.unwrap();
            let mut chunk = loop {
                match sender.tx().await.unwrap() {
                    TxOutcome::BuildRequest(builder) => {
                        sender = builder
                            .keep_subs(true)
                            .unwrap()
                            .min_int_floor(0)
                            .unwrap()
                            .max_int_ceil(60)
                            .unwrap()
                            .attr_requests_from(&paths)
                            .unwrap()
                            .fabric_filtered(false)
                            .unwrap()
                            .end()
                            .unwrap();
                    }
                    TxOutcome::GotResponse(chunk) => break chunk,
                }
            };
            while let SubscribeOutcome::NextChunk(next) = chunk.complete().await.unwrap() {
                chunk = next;
            }

            let subscriptions = || {
                server_state
                    .subscriptions()
                    .load_stats(None)
                    .current_subscriptions as usize
            };
            assert_eq!(subscriptions(), 1);

            // A change after the subscription is established: a report on a new exchange.
            let change = |value| {
                *sensor.value.lock().unwrap() = value;
                sensor.dataver.changed();
                server_im.notify_attr_changed(
                    SENSOR_ENDPOINT,
                    TEMPERATURE.id,
                    AttributeId::MeasuredValue as _,
                );
            };

            if with_handler {
                // The second change is reported only if the publisher kept the subscription.
                for value in [2230, 2310] {
                    change(value);
                    let _ =
                        select(heard.arrived.wait(), Timer::after(Duration::from_secs(2))).await;
                }
            } else {
                change(2230);
                // Until the publisher drops the subscription, or for a while.
                for _ in 0..100 {
                    if subscriptions() == 0 {
                        break;
                    }
                    Timer::after(Duration::from_millis(50)).await;
                }
            }
            subscriptions()
        };

        let server_fut = select3(
            async {
                server
                    .run(&crypto, PipeEnd(&to_client), PipeEnd(&to_server), NoNetwork)
                    .await
                    .map_err(RunError::from)
            },
            server_responder.run::<4, 4>(),
            server_im.run(),
        )
        .coalesce();

        let subscriptions = futures_lite::future::block_on(async {
            match select(flow, select(server_fut, client).coalesce()).await {
                Either::First(subscriptions) => subscriptions,
                Either::Second(result) => panic!("a node stopped: {result:?}"),
            }
        });

        Outcome {
            heard: heard.value(),
            subscriptions,
        }
    })
}

/// The server's temperature.
struct Sensor {
    value: Mutex<i16>,
    dataver: Dataver,
}

impl Sensor {
    fn new(value: i16) -> Self {
        Self {
            value: Mutex::new(value),
            dataver: Dataver::new(1),
        }
    }
}

impl temperature_measurement::ClusterHandler for &Sensor {
    const CLUSTER: Cluster<'static> = TEMPERATURE;

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<i16>, DmError> {
        Ok(Nullable::some(*self.value.lock().unwrap()))
    }

    fn min_measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<i16>, DmError> {
        Ok(Nullable::none())
    }

    fn max_measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<i16>, DmError> {
        Ok(Nullable::none())
    }
}

/// What the stack node's report handler heard.
#[derive(Default)]
struct Heard {
    value: Mutex<Option<i16>>,
    arrived: Notification,
}

impl Heard {
    fn value(&self) -> Option<i16> {
        *self.value.lock().unwrap()
    }
}

impl ReportDataHandler for Heard {
    async fn handle_report(
        &self,
        _ctx: impl ReportContext,
        report: &ReportDataResp<'_>,
    ) -> Result<(), DmError> {
        for attr in report.attr_reports.iter().flat_map(|a| a.iter()).flatten() {
            if let AttrResp::Data(data) = attr {
                *self.value.lock().unwrap() = Nullable::<i16>::from_tlv(&data.data)
                    .ok()
                    .and_then(Nullable::into_option);
            }
        }
        self.arrived.notify();
        Ok(())
    }
}

/// One direction of the in-memory network.
#[derive(Default)]
struct Pipe {
    packets: Mutex<VecDeque<Vec<u8>>>,
    sent: Notification,
}

struct PipeEnd<'a>(&'a Pipe);

impl NetworkSend for PipeEnd<'_> {
    async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), NetworkError> {
        self.0.packets.lock().unwrap().push_back(data.to_vec());
        self.0.sent.notify();
        Ok(())
    }
}

impl NetworkReceive for PipeEnd<'_> {
    async fn wait_available(&mut self) -> Result<(), NetworkError> {
        while self.0.packets.lock().unwrap().is_empty() {
            self.0.sent.wait().await;
        }
        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        self.wait_available().await?;
        let packet = self.0.packets.lock().unwrap().pop_front().unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        Ok((packet.len(), PEER_ADDR))
    }
}

/// The stack's network: its one socket sends into `.0` and receives from `.1`.
struct PipeStack<'a>(&'a Pipe, &'a Pipe);

struct PipeSocket<'a>(&'a Pipe, &'a Pipe);

impl NetStack for PipeStack<'_> {
    type Socket<'s>
        = PipeSocket<'s>
    where
        Self: 's;

    fn bind(
        &self,
        _addr: SocketAddr,
        _ipv4_interface: Ipv4Addr,
        _ipv6_interface: u32,
    ) -> impl Future<Output = Result<Self::Socket<'_>, NetworkError>> + MaybeSend {
        ready(Ok(PipeSocket(self.0, self.1)))
    }
}

impl NetSocket for PipeSocket<'_> {
    type Send<'s>
        = PipeEnd<'s>
    where
        Self: 's;

    type Receive<'s>
        = PipeEnd<'s>
    where
        Self: 's;

    type Multicast<'s>
        = NoNetwork
    where
        Self: 's;

    fn split(&mut self) -> (Self::Send<'_>, Self::Receive<'_>, Self::Multicast<'_>) {
        (PipeEnd(self.0), PipeEnd(self.1), NoNetwork)
    }
}

struct FakeNetif;

impl NetifDiag for FakeNetif {
    fn netifs(&self, f: &mut dyn FnMut(&NetifInfo) -> Result<(), DmError>) -> Result<(), DmError> {
        f(&NetifInfo {
            name: "fake0",
            operational: true,
            offprem_svc_reachable_ipv4: None,
            offprem_svc_reachable_ipv6: None,
            hw_addr: &[1, 2, 3, 4, 5, 6, 0, 0],
            ipv4_addrs: &[Ipv4Addr::new(192, 168, 0, 10)],
            ipv6_addrs: &[Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)],
            netif_type: InterfaceTypeEnum::Ethernet,
            netif_index: 7,
        })
    }
}

impl NetChangeNotif for FakeNetif {
    fn wait_changed(&self) -> impl Future<Output = ()> + MaybeSend {
        pending()
    }
}

struct NoMdns;

impl Mdns for NoMdns {
    fn run<C, S>(
        &mut self,
        _matter: &Matter<'_>,
        _crypto: &C,
        _net_stack: &S,
        _mac: &[u8],
        _ipv4: Ipv4Addr,
        _ipv6: &[Ipv6Addr],
        _interface: u32,
    ) -> impl Future<Output = Result<(), NetworkError>> + MaybeSend
    where
        C: rs_matter_crypto::Crypto,
        S: NetStack,
    {
        pending()
    }
}

/// A fabric on `matter` (index 1) that lets `peer` administer the node.
fn add_fabric(matter: &Matter<'_>, peer: u64) {
    matter.with_state(|state| {
        let fabric = state.fabrics.add_with_post_init(|_| Ok(())).unwrap();
        let mut acl = AclEntry::new(None, Privilege::ADMIN, AuthMode::Case);
        acl.add_subject(peer).unwrap();
        fabric.acl_add(acl).unwrap();
    });
}

/// A CASE session on `matter` with `remote` (both ends use session id 1, no keys).
fn add_session(
    matter: &Matter<'_>,
    crypto: &impl rs_matter_crypto::Crypto,
    local: u64,
    remote: u64,
) {
    let mut session = ReservedSession::reserve_now(matter.transport(), crypto).unwrap();
    session
        .update(
            local,
            remote,
            1,
            1,
            PEER_ADDR,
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
    session.complete();
}

/// Run `f` on a thread with a big stack: the stack's futures do not fit a test thread's.
fn on_big_stack<F, R>(f: F) -> R
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn_scoped(scope, f)
            .unwrap()
            .join()
            .unwrap()
    })
}
