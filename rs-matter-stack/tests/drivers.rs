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

//! Runs the stack over an in-memory network stack and fake drivers, and checks
//! which network each driver brings up, and when.

use core::future::{pending, ready, Future};
use core::mem::MaybeUninit;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::ops::ControlFlow;

use std::sync::Mutex;

use rs_matter_crypto::test_only_crypto;
use rs_matter_dm::clusters::gen_comm::{CommPolicy, RegulatoryLocationTypeEnum};
use rs_matter_dm::clusters::gen_diag::{GenDiag, InterfaceTypeEnum, NetifDiag, NetifInfo};
use rs_matter_dm::clusters::net_comm::{
    store_networks, NetCtl, NetCtlError, NetworkScanInfo, NetworkType, Networks, WirelessCreds,
};
use rs_matter_dm::clusters::thread_diag::ThreadDiag;
use rs_matter_dm::clusters::wifi_diag::{WifiDiag, WirelessDiag};
use rs_matter_dm::endpoints::ROOT_ENDPOINT_ID;
use rs_matter_dm::networks::any::{AnyNetCtl, AnyNetworks};
use rs_matter_dm::networks::eth::{EthNetCtl, EthNetwork};
use rs_matter_dm::networks::wireless::{
    NetCtlState, NetCtlWithStatusImpl, NoopWirelessNetCtl, ThreadNetworks, WifiNetworks,
};
use rs_matter_dm::networks::NetChangeNotif;
use rs_matter_dm_core::persist::{KvBlobStore, MemKvBlobStore, NETWORKS_KEY};
use rs_matter_dm_core::{
    Async, DmError, EmptyHandler, ImStatusErrorCode, Node, RunError, RunErrorCode,
};
use rs_matter_node::Matter;
use rs_matter_node::MATTER_PORT;
use rs_matter_node_core::session::SessionMode;
use rs_matter_node_core::test_device::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter_sc::pase::CommWindowErrorCode;
use rs_matter_stack::any::{AnyDriver, AnyNetDriver};
use rs_matter_stack::ble::GattPeripheral;
use rs_matter_stack::eth::{EthernetDriver, EthernetTask, PreexistingEthernet};
use rs_matter_stack::mdns::{Mdns, SharedMdns};
use rs_matter_stack::net::{NetSocket, NetStack, NetTcpStack};
use rs_matter_stack::network::StackNetwork;
use rs_matter_stack::tcp::{
    NoTcp, TcpConfig, TcpNetwork, TcpNetworkBuffers, TcpNetworkRead, TcpNetworkSocket,
    TcpNetworkSockets, TcpNetworkWrite,
};
use rs_matter_stack::wireless::{
    GattDriver, GattTask, PreexistingWireless, ThreadCoexDriver, ThreadCoexTask, ThreadDriver,
    ThreadTask, WifiCoexDriver, WifiCoexTask, WifiDriver, WifiTask, WirelessNetCtl,
};
use rs_matter_stack::{MatterStack, Options, RunOptions, UserTask};
use rs_matter_transport::network::btp::{AdvData, Btp};
use rs_matter_transport::network::mdns::builtin::{BuiltinMdns, SharedBuiltinMdns};
use rs_matter_transport::network::mdns::{
    MDNS_IPV4_BROADCAST_ADDR, MDNS_IPV6_BROADCAST_ADDR, MDNS_PORT,
};
use rs_matter_transport::network::{
    Address, NetworkError, NetworkErrorCode, NetworkMulticast, NetworkSend, NoNetwork,
};
use rs_matter_utils::futures::{select, yield_now, Either};
use rs_matter_utils::init::InitMaybeUninit;
use rs_matter_utils::storage::pooled::Buffers;
use rs_matter_utils::sync::MaybeSend;
use rs_matter_utils::timers::{Duration, Timer};

const BUMP_SIZE: usize = 64 * 1024;

const IPV4_INTERFACE: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 10);
const IPV6_ADDR: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const IPV6_INTERFACE: u32 = 7;

type EthMatterStack<'a, const B: usize> = MatterStack<'a, B, EthNetwork<'static>>;
type WifiMatterStack<'a, const B: usize> = MatterStack<'a, B, WifiNetworks>;
type ThreadMatterStack<'a, const B: usize> = MatterStack<'a, B, ThreadNetworks>;
type AnyMatterStack<'a, const B: usize> = MatterStack<'a, B, AnyNetworks>;

/// What the fakes saw.
#[derive(Default)]
struct Log {
    binds: Mutex<Vec<(u16, Ipv4Addr, u32)>>,
    joins: Mutex<Vec<IpAddr>>,
    sends: Mutex<usize>,
    events: Mutex<Vec<&'static str>>,
}

impl Log {
    fn event(&self, event: &'static str) {
        self.events.lock().unwrap().push(event);
    }

    fn events(&self) -> Vec<&'static str> {
        self.events.lock().unwrap().clone()
    }

    fn bound_ports(&self) -> Vec<u16> {
        self.binds.lock().unwrap().iter().map(|b| b.0).collect()
    }
}

#[derive(Clone, Copy)]
struct FakeNetStack<'a>(&'a Log);

impl<'a> NetStack for FakeNetStack<'a> {
    type Socket<'s>
        = FakeSocket<'a>
    where
        Self: 's;

    fn bind(
        &self,
        addr: SocketAddr,
        ipv4_interface: Ipv4Addr,
        ipv6_interface: u32,
    ) -> impl Future<Output = Result<Self::Socket<'_>, NetworkError>> + MaybeSend {
        self.0
            .binds
            .lock()
            .unwrap()
            .push((addr.port(), ipv4_interface, ipv6_interface));

        ready(Ok(FakeSocket(self.0)))
    }
}

#[derive(Clone, Copy)]
struct FakeTcpNetStack<'a> {
    log: &'a Log,
    buffers: &'a TcpNetworkBuffers,
    supports_client: bool,
}

impl<'a> NetStack for FakeTcpNetStack<'a> {
    type Socket<'s>
        = FakeSocket<'a>
    where
        Self: 's;

    fn bind(
        &self,
        addr: SocketAddr,
        ipv4_interface: Ipv4Addr,
        ipv6_interface: u32,
    ) -> impl Future<Output = Result<Self::Socket<'_>, NetworkError>> + MaybeSend {
        self.log
            .binds
            .lock()
            .unwrap()
            .push((addr.port(), ipv4_interface, ipv6_interface));

        ready(Ok(FakeSocket(self.log)))
    }

    fn tcp(&self) -> Option<impl NetTcpStack + '_> {
        Some(*self)
    }
}

impl<'a> NetTcpStack for FakeTcpNetStack<'a> {
    type Tcp<'s>
        = TcpNetwork<'a, NoTcp>
    where
        Self: 's;

    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<Self::Tcp<'_>, NetworkError>> + MaybeSend {
        assert_eq!(addr.port(), MATTER_PORT);
        self.log.event("tcp listener bound");
        ready(TcpNetwork::new(NoTcp, self.buffers, &TcpConfig::new()))
    }

    fn supports_client(&self) -> bool {
        self.supports_client
    }
}

#[derive(Clone)]
struct MockTcpStream {
    rx: std::sync::Arc<Mutex<std::collections::VecDeque<u8>>>,
    rx_waker: std::sync::Arc<Mutex<Option<core::task::Waker>>>,
    tx: std::sync::Arc<Mutex<Vec<u8>>>,
}

impl MockTcpStream {
    fn new(
        rx: std::sync::Arc<Mutex<std::collections::VecDeque<u8>>>,
        tx: std::sync::Arc<Mutex<Vec<u8>>>,
    ) -> Self {
        Self {
            rx,
            rx_waker: std::sync::Arc::new(Mutex::new(None)),
            tx,
        }
    }

    fn push_rx(&self, bytes: &[u8]) {
        self.rx.lock().unwrap().extend(bytes);
        if let Some(waker) = self.rx_waker.lock().unwrap().take() {
            waker.wake();
        }
    }
}

struct MockTcpRead<'a>(&'a MockTcpStream);

struct MockTcpWrite<'a>(&'a MockTcpStream);

impl TcpNetworkRead for MockTcpRead<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, NetworkError> {
        core::future::poll_fn(|cx| {
            let mut rx = self.0.rx.lock().unwrap();
            if rx.is_empty() {
                *self.0.rx_waker.lock().unwrap() = Some(cx.waker().clone());
                core::task::Poll::Pending
            } else {
                let n = buf.len().min(rx.len());
                for b in buf[..n].iter_mut() {
                    *b = rx.pop_front().unwrap();
                }
                core::task::Poll::Ready(Ok(n))
            }
        })
        .await
    }
}

impl TcpNetworkWrite for MockTcpWrite<'_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, NetworkError> {
        self.0.tx.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
}

impl TcpNetworkSocket for MockTcpStream {
    type Read<'a> = MockTcpRead<'a>;
    type Write<'a> = MockTcpWrite<'a>;

    fn split(&mut self) -> (Self::Read<'_>, Self::Write<'_>) {
        (MockTcpRead(self), MockTcpWrite(self))
    }

    async fn close(&mut self) -> Result<(), NetworkError> {
        Ok(())
    }
}

#[derive(Clone)]
struct MockTcpListener {
    peers: std::sync::Arc<Mutex<std::collections::VecDeque<(SocketAddr, MockTcpStream)>>>,
}

impl TcpNetworkSockets for MockTcpListener {
    type Socket = MockTcpStream;

    async fn accept(&self) -> Result<(SocketAddr, Self::Socket), NetworkError> {
        let peer = self.peers.lock().unwrap().pop_front();
        match peer {
            Some(peer) => Ok(peer),
            None => core::future::pending().await,
        }
    }
}

#[derive(Clone)]
struct StreamTcpNetStack<'a> {
    log: &'a Log,
    buffers: &'a TcpNetworkBuffers,
    peers: std::sync::Arc<Mutex<std::collections::VecDeque<(SocketAddr, MockTcpStream)>>>,
}

impl<'a> NetStack for StreamTcpNetStack<'a> {
    type Socket<'s>
        = FakeSocket<'a>
    where
        Self: 's;

    fn bind(
        &self,
        addr: SocketAddr,
        ipv4_interface: Ipv4Addr,
        ipv6_interface: u32,
    ) -> impl Future<Output = Result<Self::Socket<'_>, NetworkError>> + MaybeSend {
        self.log
            .binds
            .lock()
            .unwrap()
            .push((addr.port(), ipv4_interface, ipv6_interface));

        ready(Ok(FakeSocket(self.log)))
    }

    fn tcp(&self) -> Option<impl NetTcpStack + '_> {
        Some(self)
    }
}

impl<'a> NetTcpStack for StreamTcpNetStack<'a> {
    type Tcp<'s>
        = TcpNetwork<'a, MockTcpListener>
    where
        Self: 's;

    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<Self::Tcp<'_>, NetworkError>> + MaybeSend {
        assert_eq!(addr.port(), MATTER_PORT);
        self.log.event("tcp listener bound");
        ready(TcpNetwork::new(
            MockTcpListener {
                peers: self.peers.clone(),
            },
            self.buffers,
            &TcpConfig::new(),
        ))
    }
}

struct FakeSocket<'a>(&'a Log);

impl<'a> NetSocket for FakeSocket<'a> {
    type Send<'s>
        = FakeHalf<'a>
    where
        Self: 's;

    type Receive<'s>
        = NoNetwork
    where
        Self: 's;

    type Multicast<'s>
        = FakeHalf<'a>
    where
        Self: 's;

    fn split(&mut self) -> (Self::Send<'_>, Self::Receive<'_>, Self::Multicast<'_>) {
        (FakeHalf(self.0), NoNetwork, FakeHalf(self.0))
    }
}

struct FakeHalf<'a>(&'a Log);

impl NetworkSend for FakeHalf<'_> {
    async fn send_to(&mut self, _data: &[u8], _addr: Address) -> Result<(), NetworkError> {
        *self.0.sends.lock().unwrap() += 1;

        Ok(())
    }
}

impl NetworkMulticast for FakeHalf<'_> {
    async fn join(&mut self, addr: IpAddr) -> Result<(), NetworkError> {
        self.0.joins.lock().unwrap().push(addr);

        Ok(())
    }

    async fn leave(&mut self, _addr: IpAddr) -> Result<(), NetworkError> {
        Ok(())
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
            ipv4_addrs: &[IPV4_INTERFACE],
            ipv6_addrs: &[IPV6_ADDR],
            netif_type: InterfaceTypeEnum::Ethernet,
            netif_index: IPV6_INTERFACE,
        })
    }
}

impl NetChangeNotif for FakeNetif {
    fn wait_changed(&self) -> impl Future<Output = ()> + MaybeSend {
        pending()
    }
}

/// The interface of `FakeNetif`, listed only after this many failures.
struct FailingNetif(Mutex<usize>);

impl NetifDiag for FailingNetif {
    fn netifs(&self, f: &mut dyn FnMut(&NetifInfo) -> Result<(), DmError>) -> Result<(), DmError> {
        FakeNetif.netifs(f)?;

        let mut failures = self.0.lock().unwrap();

        if *failures > 0 {
            *failures -= 1;

            return Err(ImStatusErrorCode::Failure.into());
        }

        Ok(())
    }
}

impl NetChangeNotif for FailingNetif {
    fn wait_changed(&self) -> impl Future<Output = ()> + MaybeSend {
        pending()
    }
}

struct FakeGatt<'a>(&'a Log);

impl GattPeripheral for FakeGatt<'_> {
    async fn run(
        &mut self,
        _btp: &Btp,
        _service_name: &str,
        _service_adv: &AdvData,
    ) -> Result<(), NetworkError> {
        self.0.event("gatt running");

        // About as large as the future of a real peripheral
        let mut buf = [0u8; 4096];
        core::hint::black_box(&mut buf);
        pending::<()>().await;
        core::hint::black_box(&mut buf);

        Ok(())
    }
}

/// The operational radio connects immediately and stays attached until BLE takes over.
struct ConnectingNetCtl<'a> {
    net_type: NetworkType,
    log: &'a Log,
}

impl NetCtl for ConnectingNetCtl<'_> {
    fn net_type(&self) -> NetworkType {
        self.net_type
    }

    async fn scan<F>(&self, _: Option<&[u8]>, _: F) -> Result<(), NetCtlError>
    where
        F: FnMut(&NetworkScanInfo) -> ControlFlow<()> + MaybeSend,
    {
        unreachable!()
    }

    async fn connect(&self, creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
        self.net_type.check_creds(creds)?;
        self.log.event("connect");
        Ok(())
    }
}

impl WirelessDiag for ConnectingNetCtl<'_> {
    fn connected(&self) -> Result<bool, NetCtlError> {
        Ok(self.log.events.lock().unwrap().last() == Some(&"connect"))
    }
}

impl ThreadDiag for ConnectingNetCtl<'_> {}
impl WifiDiag for ConnectingNetCtl<'_> {}

impl NetChangeNotif for ConnectingNetCtl<'_> {
    async fn wait_changed(&self) {
        pending().await
    }
}

/// A driver over a single radio, which is either in BLE mode or in Thread mode.
struct FakeRadio<'a> {
    log: &'a Log,
    net_ctl: NoopWirelessNetCtl,
    mdns: BuiltinMdns,
}

impl GattDriver for FakeRadio<'_> {
    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: GattTask,
    {
        self.log.event("ble up");

        let result = task.run(FakeGatt(self.log)).await;

        self.log.event("ble down");

        result
    }
}

impl ThreadDriver for FakeRadio<'_> {
    type NetCtl<'a>
        = &'a NoopWirelessNetCtl
    where
        Self: 'a;

    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: ThreadTask,
    {
        self.log.event("thread up");

        task.run(
            FakeNetStack(self.log),
            &FakeNetif,
            &self.net_ctl,
            &mut self.mdns,
        )
        .await
    }
}

/// A driver for Ethernet, Wifi or Thread, whichever `net_type` names. Logs the network
/// it brings up.
struct FakeAny<'a> {
    log: &'a Log,
    net_type: NetworkType,
    net_ctl: NoopWirelessNetCtl,
    mdns: BuiltinMdns,
}

impl<'a> FakeAny<'a> {
    fn new(log: &'a Log, net_type: NetworkType) -> Self {
        Self {
            log,
            net_type,
            net_ctl: NoopWirelessNetCtl::new(net_type),
            mdns: BuiltinMdns::new(),
        }
    }
}

impl AnyDriver for FakeAny<'_> {
    type WifiCtl<'a>
        = &'a NoopWirelessNetCtl
    where
        Self: 'a;

    type ThreadCtl<'a>
        = &'a NoopWirelessNetCtl
    where
        Self: 'a;

    fn net_type(&self) -> NetworkType {
        self.net_type
    }
}

impl EthernetDriver for FakeAny<'_> {
    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: EthernetTask,
    {
        self.log.event("eth up");

        task.run(FakeNetStack(self.log), &FakeNetif, &(), &mut self.mdns)
            .await
    }
}

impl ThreadCoexDriver for FakeAny<'_> {
    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: ThreadCoexTask,
    {
        self.log.event("thread up");

        task.run(
            FakeNetStack(self.log),
            &FakeNetif,
            &self.net_ctl,
            &mut self.mdns,
            FakeGatt(self.log),
        )
        .await
    }
}

impl WifiCoexDriver for FakeAny<'_> {
    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: WifiCoexTask,
    {
        self.log.event("wifi up");

        task.run(
            FakeNetStack(self.log),
            &FakeNetif,
            &self.net_ctl,
            &mut self.mdns,
            FakeGatt(self.log),
        )
        .await
    }
}

impl ThreadDriver for FakeAny<'_> {
    type NetCtl<'a>
        = &'a NoopWirelessNetCtl
    where
        Self: 'a;

    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: ThreadTask,
    {
        self.log.event("thread up");

        task.run(
            FakeNetStack(self.log),
            &FakeNetif,
            &self.net_ctl,
            &mut self.mdns,
        )
        .await
    }
}

impl WifiDriver for FakeAny<'_> {
    type NetCtl<'a>
        = &'a NoopWirelessNetCtl
    where
        Self: 'a;

    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: WifiTask,
    {
        self.log.event("wifi up");

        task.run(
            FakeNetStack(self.log),
            &FakeNetif,
            &self.net_ctl,
            &mut self.mdns,
        )
        .await
    }
}

impl GattDriver for FakeAny<'_> {
    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: GattTask,
    {
        self.log.event("ble up");

        task.run(FakeGatt(self.log)).await
    }
}

/// The Wi-Fi and Thread diagnostics of an interface that is not a network controller.
struct FakeWirelessDiag;

impl WirelessDiag for FakeWirelessDiag {}

impl WifiDiag for FakeWirelessDiag {}

impl ThreadDiag for FakeWirelessDiag {}

/// The interfaces of a host: only the third one is what Matter should use.
struct FakeHostNetifs;

impl NetifDiag for FakeHostNetifs {
    fn netifs(&self, f: &mut dyn FnMut(&NetifInfo) -> Result<(), DmError>) -> Result<(), DmError> {
        let netif = |name, ipv4_addrs, ipv6_addrs, netif_index| NetifInfo {
            name,
            operational: true,
            offprem_svc_reachable_ipv4: None,
            offprem_svc_reachable_ipv6: None,
            hw_addr: &[1, 2, 3, 4, 5, 6, 0, 0],
            ipv4_addrs,
            ipv6_addrs,
            netif_type: InterfaceTypeEnum::Ethernet,
            netif_index,
        };

        const GLOBAL: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);

        // The loopback one, and one with a routable IPv6 address only
        f(&netif(
            "lo",
            &[Ipv4Addr::LOCALHOST],
            &[Ipv6Addr::LOCALHOST],
            1,
        ))?;
        f(&netif("tun0", &[], &[GLOBAL], 2))?;
        // The one to use, followed by a virtual one which only ties with it
        f(&netif(
            "eth0",
            &[IPV4_INTERFACE],
            &[IPV6_ADDR],
            IPV6_INTERFACE,
        ))?;
        f(&netif(
            "docker0",
            &[Ipv4Addr::new(192, 168, 0, 20)],
            &[IPV6_ADDR],
            8,
        ))
    }
}

impl NetChangeNotif for FakeHostNetifs {
    fn wait_changed(&self) -> impl Future<Output = ()> + MaybeSend {
        pending()
    }
}

/// Run an Ethernet stack for a moment, and return its outcome if it exits.
/// Logs when the stack starts it.
struct FakeUserTask<'a>(&'a Log);

impl UserTask for FakeUserTask<'_> {
    fn run<S, N>(
        &mut self,
        _net_stack: S,
        _netif: N,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
    {
        self.0.event("user task");

        pending()
    }
}

/// A `GenDiag` that borrows the node, which the stack it is given to owns.
struct NodeDiag<'a>(&'a Matter<'a>);

impl GenDiag for NodeDiag<'_> {
    fn test_event_triggers_enabled(&self) -> Result<bool, DmError> {
        Ok(self.0.port() != 0)
    }

    fn test_event_trigger(&self, _key: &[u8], _trigger: u64) -> Result<(), DmError> {
        Ok(())
    }
}

/// A `CommPolicy` that opens a commissioning window once the last fabric is removed.
struct ReopenPolicy;

impl CommPolicy for ReopenPolicy {
    fn concurrent_connection_supported(&self) -> bool {
        true
    }

    fn failsafe_expiry_len_secs(&self) -> u16 {
        120
    }

    fn failsafe_max_cml_secs(&self) -> u16 {
        900
    }

    fn location_cap(&self) -> RegulatoryLocationTypeEnum {
        RegulatoryLocationTypeEnum::IndoorOutdoor
    }

    fn open_comm_window_on_last_fabric(&self) -> bool {
        true
    }
}

fn run_ethernet<C, U, N, O>(
    stack: &EthMatterStack<'_, BUMP_SIZE>,
    crypto: C,
    net_stack: U,
    netif: N,
    options: O,
) -> Option<Result<(), RunError>>
where
    C: rs_matter_crypto::Crypto,
    U: NetStack,
    N: NetifDiag + NetChangeNotif,
    O: RunOptions,
{
    run_ethernet_for(stack, crypto, net_stack, netif, options, |_| {}, 300)
}

/// Like `run_ethernet`, but calls `prepare` on the started up stack before it runs, and runs
/// it for `millis`.
fn run_ethernet_for<C, U, N, O>(
    stack: &EthMatterStack<'_, BUMP_SIZE>,
    crypto: C,
    net_stack: U,
    netif: N,
    options: O,
    prepare: impl FnOnce(&EthMatterStack<'_, BUMP_SIZE>),
    millis: u64,
) -> Option<Result<(), RunError>>
where
    C: rs_matter_crypto::Crypto,
    U: NetStack,
    N: NetifDiag + NetChangeNotif,
    O: RunOptions,
{
    const NODE: Node = Node {
        endpoints: &[EthMatterStack::<0>::eth_root_endpoint()],
    };

    let mut rand = crypto.weak_rand().unwrap();

    let handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(EthMatterStack::<0>::root_handler(
            stack.matter(),
            &(),
            &mut rand,
        )),
    );

    let mut store = MemKvBlobStore::new();
    futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

    let kv = stack.matter().kv(store);

    prepare(stack);

    futures_lite::future::block_on(run_for(
        stack.run_eth(
            PreexistingEthernet::new(net_stack, netif, &(), BuiltinMdns::new()),
            &crypto,
            (NODE, handler),
            kv,
            options,
        ),
        millis,
    ))
}

/// Run `f` on a thread with a big stack, as the futures of the stack do not
/// fit the default stack of the test threads in a debug build.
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

fn leak<T>() -> &'static mut MaybeUninit<T> {
    Box::leak(Box::new_uninit())
}

async fn run_for<F>(fut: F, millis: u64) -> Option<Result<(), RunError>>
where
    F: Future<Output = Result<(), RunError>>,
{
    let mut fut = core::pin::pin!(fut);
    let mut timer = core::pin::pin!(Timer::after(Duration::from_millis(millis)));

    match select(&mut fut, &mut timer).await {
        Either::First(result) => Some(result),
        Either::Second(_) => None,
    }
}

#[test]
fn ethernet_binds_the_matter_and_the_mdns_sockets() {
    const NODE: Node = Node {
        endpoints: &[EthMatterStack::<0>::eth_root_endpoint()],
    };

    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

        let handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(EthMatterStack::<0>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );

        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

        let kv = stack.matter().kv(store);

        let result = futures_lite::future::block_on(run_for(
            stack.run_eth(
                PreexistingEthernet::new(FakeNetStack(&log), &FakeNetif, &(), BuiltinMdns::new()),
                &crypto,
                (NODE, handler),
                kv,
                (),
            ),
            300,
        ));

        assert!(result.is_none(), "The stack exited: {result:?}");

        let mut binds = log.binds.lock().unwrap().clone();
        binds.sort();

        assert_eq!(
            binds,
            vec![
                (MDNS_PORT, IPV4_INTERFACE, IPV6_INTERFACE),
                (MATTER_PORT, Ipv4Addr::UNSPECIFIED, 0),
            ]
        );

        assert_eq!(
            *log.joins.lock().unwrap(),
            vec![
                IpAddr::V4(MDNS_IPV4_BROADCAST_ADDR),
                IpAddr::V6(MDNS_IPV6_BROADCAST_ADDR),
            ]
        );

        // The mDNS responder announced the commissioning window
        assert!(*log.sends.lock().unwrap() > 0);
    });
}

#[test]
fn concurrent_commissioning_runs_ble_next_to_the_operational_network() {
    const NODE: Node = Node {
        endpoints: &[WifiMatterStack::<0>::wifi_root_endpoint()],
    };

    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<WifiMatterStack<BUMP_SIZE>>().init_with(WifiMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

        let handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(WifiMatterStack::<0>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );

        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

        let kv = stack.matter().kv(store);

        let result = futures_lite::future::block_on(run_for(
            stack.run_wifi(
                PreexistingWireless::new(
                    FakeNetStack(&log),
                    &FakeNetif,
                    NoopWirelessNetCtl::new(NetworkType::Wifi),
                    BuiltinMdns::new(),
                    FakeGatt(&log),
                ),
                &crypto,
                (NODE, handler),
                kv,
                (),
            ),
            300,
        ));

        assert!(result.is_none(), "The stack exited: {result:?}");

        assert_eq!(log.events(), vec!["gatt running"]);

        assert!(log.bound_ports().contains(&MATTER_PORT));
    });
}

const ANY_ETH_NODE: Node = Node {
    endpoints: &[EthMatterStack::<0>::eth_root_endpoint()],
};
const ANY_WIFI_NODE: Node = Node {
    endpoints: &[WifiMatterStack::<0>::wifi_root_endpoint()],
};
const ANY_THREAD_NODE: Node = Node {
    endpoints: &[ThreadMatterStack::<0>::thread_root_endpoint()],
};

#[test]
fn any_runs_the_network_the_driver_names() {
    assert_eq!(
        run_any(NetworkType::Ethernet, ANY_ETH_NODE, false),
        vec!["eth up"]
    );
    assert_eq!(
        run_any(NetworkType::Wifi, ANY_WIFI_NODE, false),
        vec!["wifi up", "gatt running"]
    );
    assert_eq!(
        run_any(NetworkType::Thread, ANY_THREAD_NODE, false),
        vec!["thread up", "gatt running"]
    );
}

#[test]
fn any_oper_runs_the_network_without_ble() {
    assert_eq!(
        run_any(NetworkType::Ethernet, ANY_ETH_NODE, true),
        vec!["eth up"]
    );
    assert_eq!(
        run_any(NetworkType::Wifi, ANY_WIFI_NODE, true),
        vec!["wifi up"]
    );
    assert_eq!(
        run_any(NetworkType::Thread, ANY_THREAD_NODE, true),
        vec!["thread up"]
    );
}

#[test]
fn any_refuses_a_driver_for_another_network() {
    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<AnyMatterStack<BUMP_SIZE>>().init_with(AnyMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        futures_lite::future::block_on(
            stack.networks(|networks| networks.set_net_type(NetworkType::Wifi)),
        );

        let kv = stack.matter().kv(MemKvBlobStore::new());

        let result = futures_lite::future::block_on(run_for(
            stack.run(
                FakeAny::new(&log, NetworkType::Thread),
                &crypto,
                (ANY_THREAD_NODE, EmptyHandler),
                kv,
                (),
            ),
            300,
        ));

        assert!(
            matches!(&result, Some(Err(err)) if err.code() == RunErrorCode::Failed),
            "{result:?}"
        );
        assert!(log.events().is_empty());
    });
}

#[test]
fn any_net_driver_refuses_to_run_another_network() {
    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let driver: AnyNetDriver<
            PreexistingEthernet<FakeNetStack<'_>, &FakeNetif, &(), BuiltinMdns>,
            (),
            (),
        > = AnyNetDriver::Wifi(());

        let kv = stack.matter().kv(MemKvBlobStore::new());

        let result = futures_lite::future::block_on(run_for(
            stack.run_eth(driver, &crypto, (ANY_ETH_NODE, EmptyHandler), kv, ()),
            300,
        ));

        assert!(
            matches!(&result, Some(Err(err)) if err.code() == RunErrorCode::Failed),
            "{result:?}"
        );
        assert!(log.bound_ports().is_empty());
    });
}

#[test]
fn select_net_type_takes_the_saved_network() {
    let stack = leak::<AnyMatterStack<BUMP_SIZE>>().init_with(AnyMatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));

    let mut store = MemKvBlobStore::new();
    let mut buf = [0; 1024];

    // Nothing saved: the default
    let net_type = futures_lite::future::block_on(stack.select_net_type(
        &mut store,
        &mut buf,
        NetworkType::Wifi,
    ))
    .unwrap();

    assert_eq!(net_type, NetworkType::Wifi);

    // An Ethernet store saves its type, though it has no networks
    let mut data = [0; 64];
    let len = AnyNetworks::<2>::new(NetworkType::Ethernet)
        .save(&mut data)
        .unwrap()
        .unwrap();

    store.store(NETWORKS_KEY, &data[..len], &mut buf).unwrap();

    let net_type = futures_lite::future::block_on(stack.select_net_type(
        &mut store,
        &mut buf,
        NetworkType::Wifi,
    ))
    .unwrap();

    assert_eq!(net_type, NetworkType::Ethernet);
    assert_eq!(
        futures_lite::future::block_on(stack.networks(|networks| networks.net_type())),
        Some(NetworkType::Ethernet)
    );
}

#[test]
fn any_net_driver_runs_the_driver_it_holds() {
    type Driver<'a> = AnyNetDriver<
        PreexistingEthernet<FakeNetStack<'a>, &'static FakeNetif, &'static (), BuiltinMdns>,
        PreexistingWireless<
            FakeNetStack<'a>,
            &'static FakeNetif,
            NoopWirelessNetCtl,
            BuiltinMdns,
            FakeGatt<'a>,
        >,
        PreexistingWireless<
            FakeNetStack<'a>,
            &'static FakeNetif,
            NoopWirelessNetCtl,
            BuiltinMdns,
            FakeGatt<'a>,
        >,
    >;

    for (net_type, node) in [
        (NetworkType::Ethernet, ANY_ETH_NODE),
        (NetworkType::Wifi, ANY_WIFI_NODE),
        (NetworkType::Thread, ANY_THREAD_NODE),
    ] {
        let events = on_big_stack(move || {
            let log = Log::default();
            let crypto = test_only_crypto();

            let stack = leak::<AnyMatterStack<BUMP_SIZE>>().init_with(AnyMatterStack::init(
                &TEST_DEV_DET,
                TEST_DEV_COMM,
                &TEST_DEV_ATT,
            ));

            futures_lite::future::block_on(
                stack.networks(|networks| networks.set_net_type(net_type)),
            );

            let wireless = || {
                PreexistingWireless::new(
                    FakeNetStack(&log),
                    &FakeNetif,
                    NoopWirelessNetCtl::new(net_type),
                    BuiltinMdns::new(),
                    FakeGatt(&log),
                )
            };

            let driver: Driver = match net_type {
                NetworkType::Ethernet => AnyNetDriver::Eth(PreexistingEthernet::new(
                    FakeNetStack(&log),
                    &FakeNetif,
                    &(),
                    BuiltinMdns::new(),
                )),
                NetworkType::Wifi => AnyNetDriver::Wifi(wireless()),
                NetworkType::Thread => AnyNetDriver::Thread(wireless()),
            };

            let mut store = MemKvBlobStore::new();
            futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

            let kv = stack.matter().kv(store);

            let result = futures_lite::future::block_on(run_for(
                stack.run(driver, &crypto, (node, EmptyHandler), kv, ()),
                300,
            ));

            assert!(result.is_none(), "The stack exited: {result:?}");
            assert!(log.bound_ports().contains(&MATTER_PORT));

            log.events()
        });

        let expected: Vec<&str> = if net_type == NetworkType::Ethernet {
            vec![]
        } else {
            vec!["gatt running"]
        };

        assert_eq!(events, expected, "{net_type:?}");
    }
}

/// Run an `AnyNetworks` stack for a moment over a driver for `net_type`, with `run_oper`
/// if `oper` or `run` otherwise, and return the driver's log. Panics if the stack exits
/// or does not bind its port.
fn run_any(net_type: NetworkType, node: Node<'static>, oper: bool) -> Vec<&'static str> {
    on_big_stack(move || {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<AnyMatterStack<BUMP_SIZE>>().init_with(AnyMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        futures_lite::future::block_on(stack.networks(|networks| networks.set_net_type(net_type)));

        let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

        let handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(AnyMatterStack::<0>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );

        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

        let kv = stack.matter().kv(store);

        let driver = FakeAny::new(&log, net_type);

        let result = if oper {
            futures_lite::future::block_on(run_for(
                stack.run_oper(driver, &crypto, (node, handler), kv, ()),
                300,
            ))
        } else {
            futures_lite::future::block_on(run_for(
                stack.run(driver, &crypto, (node, handler), kv, ()),
                300,
            ))
        };

        assert!(result.is_none(), "The stack exited: {result:?}");

        assert!(log.bound_ports().contains(&MATTER_PORT));

        log.events()
    })
}

#[test]
fn wifi_oper_accepts_a_driver_without_gatt() {
    const NODE: Node = Node {
        endpoints: &[WifiMatterStack::<0>::wifi_root_endpoint()],
    };

    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<WifiMatterStack<BUMP_SIZE>>().init_with(WifiMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

        let handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(WifiMatterStack::<0>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );

        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

        let kv = stack.matter().kv(store);

        let result = futures_lite::future::block_on(run_for(
            stack.run_wifi_oper(
                // `()` is not a `GattPeripheral`, so this driver is not a `GattDriver`
                PreexistingWireless::new(
                    FakeNetStack(&log),
                    &FakeNetif,
                    NoopWirelessNetCtl::new(NetworkType::Wifi),
                    BuiltinMdns::new(),
                    (),
                ),
                &crypto,
                (NODE, handler),
                kv,
                FakeUserTask(&log),
            ),
            300,
        ));

        assert!(result.is_none(), "The stack exited: {result:?}");

        assert_eq!(log.events(), vec!["user task"]);

        assert!(log.bound_ports().contains(&MATTER_PORT));
    });
}

#[test]
fn thread_oper_accepts_a_driver_without_gatt() {
    const NODE: Node = Node {
        endpoints: &[ThreadMatterStack::<0>::thread_root_endpoint()],
    };

    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<ThreadMatterStack<BUMP_SIZE>>().init_with(ThreadMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

        let handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(ThreadMatterStack::<0>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );

        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

        let kv = stack.matter().kv(store);

        let result = futures_lite::future::block_on(run_for(
            stack.run_thread_oper(
                // `()` is not a `GattPeripheral`, so this driver is not a `GattDriver`
                PreexistingWireless::new(
                    FakeNetStack(&log),
                    &FakeNetif,
                    NoopWirelessNetCtl::new(NetworkType::Thread),
                    BuiltinMdns::new(),
                    (),
                ),
                &crypto,
                (NODE, handler),
                kv,
                FakeUserTask(&log),
            ),
            300,
        ));

        assert!(result.is_none(), "The stack exited: {result:?}");

        assert_eq!(log.events(), vec!["user task"]);

        assert!(log.bound_ports().contains(&MATTER_PORT));
    });
}

#[test]
fn wifi_no_net_comm_runs_with_diagnostics_only() {
    on_big_stack(|| {
        const NODE: Node = Node {
            endpoints: &[WifiMatterStack::<0>::wifi_no_net_comm_root_endpoint()],
        };

        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<MatterStack<BUMP_SIZE, WifiNetworks<0>>>().init_with(MatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

        let handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(WifiMatterStack::<0>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );

        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

        let wifi = PreexistingWireless::new(
            FakeNetStack(&log),
            &FakeNetif,
            FakeWirelessDiag,
            BuiltinMdns::new(),
            (),
        );

        let result = futures_lite::future::block_on(run_for(
            stack.run_wifi_no_net_comm(
                wifi,
                &crypto,
                (NODE, handler),
                stack.matter().kv(store),
                FakeUserTask(&log),
            ),
            300,
        ));

        assert!(result.is_none(), "The stack exited: {result:?}");
        assert!(log.bound_ports().contains(&MATTER_PORT));
        assert_eq!(log.events(), vec!["user task"]);
    });
}

#[test]
fn thread_no_net_comm_runs_with_diagnostics_only() {
    on_big_stack(|| {
        const NODE: Node = Node {
            endpoints: &[ThreadMatterStack::<0>::thread_no_net_comm_root_endpoint()],
        };

        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<MatterStack<BUMP_SIZE, ThreadNetworks<0>>>().init_with(
            MatterStack::init(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT),
        );

        let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

        let handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(ThreadMatterStack::<0>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );

        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

        let thread = PreexistingWireless::new(
            FakeNetStack(&log),
            &FakeNetif,
            FakeWirelessDiag,
            BuiltinMdns::new(),
            (),
        );

        let result = futures_lite::future::block_on(run_for(
            stack.run_thread_no_net_comm(
                thread,
                &crypto,
                (NODE, handler),
                stack.matter().kv(store),
                FakeUserTask(&log),
            ),
            300,
        ));

        assert!(result.is_none(), "The stack exited: {result:?}");
        assert!(log.bound_ports().contains(&MATTER_PORT));
        assert_eq!(log.events(), vec!["user task"]);
    });
}

#[test]
fn oper_keeps_the_network_when_the_device_opens_a_window() {
    on_big_stack(|| {
        let log = Log::default();

        run_commissioned_thread(&log, true, |stack| open_window(stack, &log));

        // No handover to BLE, and the network is not restarted either
        assert_eq!(log.events(), vec!["thread up"]);
    });
}

#[test]
fn non_concurrent_hands_the_radio_back_when_the_device_opens_a_window() {
    on_big_stack(|| {
        let log = Log::default();

        run_commissioned_thread(&log, false, |stack| open_window(stack, &log));

        assert_eq!(log.events(), vec!["thread up", "ble up", "gatt running"]);
    });
}

/// Each BLE phase has to give its memory back, as the device can open any number of windows.
#[test]
fn non_concurrent_can_open_a_window_many_times() {
    on_big_stack(|| {
        let log = &Log::default();

        run_commissioned_thread(log, false, |stack| async move {
            Timer::after(Duration::from_millis(200)).await;

            for _ in 0..20 {
                stack
                    .open_basic_comm_window(test_only_crypto(), &())
                    .unwrap();
                yield_now().await;
                assert_eq!(log.events().last(), Some(&"gatt running"));

                stack.matter().close_comm_window(&());
                yield_now().await;
                assert_eq!(log.events().last(), Some(&"thread up"));
            }

            Ok(())
        });
    });
}

#[test]
fn non_concurrent_hands_the_radio_back_when_the_commissioning_fails() {
    on_big_stack(|| {
        let log = Log::default();

        run_commissioned_thread(&log, false, |stack| fail_commissioning(stack, &log));

        assert_eq!(log.events(), vec!["thread up", "ble up", "gatt running"]);
    });
}

const SAVED_THREAD: WirelessCreds<'static> = WirelessCreds::Thread {
    // Channel, PAN ID, extended PAN ID and network key
    dataset_tlv: &[
        0, 3, 0, 0, 15, 1, 2, 0x12, 0x34, 2, 8, 1, 2, 3, 4, 5, 6, 7, 8, 5, 16, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0,
    ],
};
const SAVED_WIFI: WirelessCreds<'static> = WirelessCreds::Wifi {
    ssid: b"test",
    pass: b"password",
};

#[test]
fn any_controller_forwards_background_connect_support() {
    let log = Log::default();
    let wifi = NoopWirelessNetCtl::new(NetworkType::Wifi);
    let thread = ConnectingNetCtl {
        net_type: NetworkType::Thread,
        log: &log,
    };

    for (ctl, expected) in [
        (AnyNetCtl::Eth(EthNetCtl::new_default()), false),
        (AnyNetCtl::Wifi(&wifi), false),
        (AnyNetCtl::Thread(&thread), true),
    ] {
        assert_eq!(
            WirelessNetCtl::Operational(&ctl).supports_background_connect(),
            expected
        );
    }
}

#[test]
fn ble_only_defers_an_explicit_connect() {
    for (net_type, creds) in [
        (NetworkType::Thread, SAVED_THREAD),
        (NetworkType::Wifi, SAVED_WIFI),
    ] {
        let state = NetCtlState::new_with_mutex();
        let ctl = NetCtlWithStatusImpl::new(
            &state,
            WirelessNetCtl::<NoopWirelessNetCtl>::Commissioning(net_type),
        );

        assert!(!ctl.supports_background_connect());
        futures_lite::future::block_on(ctl.connect(&creds)).unwrap();
        state.lock(|state| {
            assert!(state.is_prov_ready());
            assert_eq!(state.network_id.as_slice(), creds.id().unwrap());
        });
    }
}

#[test]
fn non_concurrent_thread_reopens_with_a_saved_network() {
    check_reopened_window(SAVED_THREAD);
}

#[test]
fn non_concurrent_wifi_reopens_with_a_saved_network() {
    check_reopened_window(SAVED_WIFI);
}

// The original loop never yielded, so a timer on the stack's executor cannot bound this test.
fn check_reopened_window(creds: WirelessCreds<'static>) {
    let (done, finished) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            futures_lite::future::block_on(reopen_window(creds));
            done.send(()).unwrap();
        })
        .unwrap();

    if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
        finished.recv_timeout(std::time::Duration::from_secs(20))
    {
        panic!("The stack never yielded");
    }
    worker.join().unwrap();
}

async fn reopen_window(creds: WirelessCreds<'_>) {
    let log = Log::default();
    let crypto = test_only_crypto();
    let radio = |net_type| {
        PreexistingWireless::new(
            FakeNetStack(&log),
            &FakeNetif,
            ConnectingNetCtl {
                net_type,
                log: &log,
            },
            BuiltinMdns::new(),
            FakeGatt(&log),
        )
    };

    match creds {
        WirelessCreds::Thread { .. } => {
            let stack =
                ThreadMatterStack::<BUMP_SIZE>::new(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT);
            let store = paired_device(&stack, &creds).await;
            let run = stack.run_thread_no_coex(
                radio(NetworkType::Thread),
                &crypto,
                (ANY_THREAD_NODE, EmptyHandler),
                stack.kv(store),
                (),
            );
            exercise_window(&stack, &log, run).await;
        }
        WirelessCreds::Wifi { .. } => {
            let stack =
                WifiMatterStack::<BUMP_SIZE>::new(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT);
            let store = paired_device(&stack, &creds).await;
            let run = stack.run_wifi_no_coex(
                radio(NetworkType::Wifi),
                &crypto,
                (ANY_WIFI_NODE, EmptyHandler),
                stack.kv(store),
                (),
            );
            exercise_window(&stack, &log, run).await;
        }
    }
}

async fn paired_device<S: StackNetwork>(
    stack: &MatterStack<'_, BUMP_SIZE, S>,
    creds: &WirelessCreds<'_>,
) -> MemKvBlobStore {
    let mut store = MemKvBlobStore::new();
    stack.startup(test_only_crypto(), &mut store).await.unwrap();
    stack.matter().with_state(|state| {
        state.fabrics.add_with_post_init(|_| Ok(())).unwrap();
    });
    stack.matter().close_comm_window(&());
    stack
        .networks(|networks| {
            networks.add_or_update(creds).unwrap();
            networks.set_managed(true).unwrap();
            store_networks(networks, NETWORKS_KEY, stack.kv(&mut store)).unwrap();
        })
        .await;
    store
}

async fn exercise_window<S: StackNetwork>(
    stack: &MatterStack<'_, BUMP_SIZE, S>,
    log: &Log,
    run: impl Future<Output = Result<(), RunError>>,
) {
    let mut run = core::pin::pin!(run);
    assert!(run_for(&mut run, 200).await.is_none());
    assert_eq!(log.events(), ["connect"]);

    stack
        .open_basic_comm_window(test_only_crypto(), &())
        .unwrap();
    // A spurious deferred connect stops BLE after a one-second poll and a two-second delay.
    assert!(run_for(&mut run, 4_000).await.is_none());
    assert!(stack
        .matter()
        .comm_window_state()
        .is_open_on_all_transports());
    assert_eq!(log.events(), ["connect", "gatt running"]);

    stack.matter().close_comm_window(&());
    assert!(run_for(&mut run, 200).await.is_none());
    assert_eq!(log.events(), ["connect", "gatt running", "connect"]);
}

/// Leave the commissioned stack as non-concurrent commissioning leaves it after the handover
/// to Thread - the window still open, and the fail-safe armed - and let the fail-safe expire.
async fn fail_commissioning(
    stack: &ThreadMatterStack<'_, BUMP_SIZE>,
    log: &Log,
) -> Result<(), RunError> {
    Timer::after(Duration::from_millis(200)).await;

    stack.matter().with_state(|state| {
        state
            .failsafe
            .arm(1, 0, &SessionMode::Pase { fab_idx: 0 }, false)
            .unwrap();
    });
    stack.matter().transport().notify_timeouts_changed();

    stack
        .open_basic_comm_window(test_only_crypto(), &())
        .unwrap();

    // The armed fail-safe keeps the radio on Thread
    Timer::after(Duration::from_millis(200)).await;

    assert_eq!(log.events(), vec!["thread up"]);

    Timer::after(Duration::from_millis(1200)).await;

    Ok(())
}

/// Open a commissioning window for the device itself, once the commissioned stack runs.
async fn open_window(stack: &ThreadMatterStack<'_, BUMP_SIZE>, log: &Log) -> Result<(), RunError> {
    Timer::after(Duration::from_millis(200)).await;

    assert_eq!(log.events(), vec!["thread up"]);

    stack
        .open_basic_comm_window(test_only_crypto(), &())
        .unwrap();

    Timer::after(Duration::from_millis(200)).await;

    assert!(stack
        .matter()
        .comm_window_state()
        .is_open_on_all_transports());

    Ok(())
}

/// Run a commissioned Thread stack with `run_thread_oper` (or with `run_thread_no_coex`, if `oper` is `false`), and
/// run `act` meanwhile. Panics if the stack exits before `act` is done.
fn run_commissioned_thread<F, A>(log: &Log, oper: bool, act: A)
where
    A: FnOnce(&'static ThreadMatterStack<'static, BUMP_SIZE>) -> F,
    F: Future<Output = Result<(), RunError>>,
{
    const NODE: Node = Node {
        endpoints: &[ThreadMatterStack::<0>::thread_root_endpoint()],
    };

    let crypto = test_only_crypto();

    let stack = leak::<ThreadMatterStack<BUMP_SIZE>>().init_with(ThreadMatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));

    let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

    let handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(ThreadMatterStack::<0>::root_handler(
            stack.matter(),
            &(),
            &mut rand,
        )),
    );

    let mut store = MemKvBlobStore::new();
    futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

    // A commissioned device, with the window of the initial commissioning closed
    stack.matter().with_state(|state| {
        state.fabrics.add_with_post_init(|_| Ok(())).unwrap();
    });

    stack.matter().close_comm_window(&());

    let kv = stack.matter().kv(store);

    let radio = FakeRadio {
        log,
        net_ctl: NoopWirelessNetCtl::new(NetworkType::Thread),
        mdns: BuiltinMdns::new(),
    };

    let run = async {
        if oper {
            stack
                .run_thread_oper(radio, &crypto, (NODE, handler), kv, ())
                .await
        } else {
            stack
                .run_thread_no_coex(radio, &crypto, (NODE, handler), kv, ())
                .await
        }
    };

    let act = act(stack);

    futures_lite::future::block_on(async {
        let mut run = core::pin::pin!(run);
        let mut act = core::pin::pin!(act);

        match select(&mut run, &mut act).await {
            Either::First(result) => panic!("The stack exited: {result:?}"),
            Either::Second(result) => result.unwrap(),
        }
    });
}

#[test]
fn operational_tcp_listener_binds_and_advertises() {
    struct CheckAdvertisement<'a>(&'a Matter<'a>, Option<&'static str>);
    impl UserTask for CheckAdvertisement<'_> {
        fn run<S, N>(
            &mut self,
            _: S,
            _: N,
        ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
        where
            S: NetStack,
            N: NetifDiag + NetChangeNotif,
        {
            let matter = self.0;
            let expected = self.1;
            async move {
                let service = rs_matter_transport::network::MatterLocalService::Commissioned {
                    compressed_fabric_id: 1,
                    node_id: 2,
                };
                let mut buffer = [0u8; 512];
                let (mut record, _) = service.service(matter, &mut buffer).unwrap();
                assert_eq!(
                    record
                        .txt_kvs
                        .find(|(key, _)| *key == "T")
                        .map(|(_, value)| value),
                    expected
                );
                pending::<Result<(), RunError>>().await
            }
        }
    }
    on_big_stack(|| {
        let buffers = leak::<TcpNetworkBuffers>().init_with(TcpNetworkBuffers::init());

        // UDP-only stack must NOT advertise T.
        let log = Log::default();
        let crypto = test_only_crypto();
        let stack = &*leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));
        let result = run_ethernet(
            stack,
            &crypto,
            FakeNetStack(&log),
            &FakeNetif,
            CheckAdvertisement(stack.matter(), None),
        );
        assert!(result.is_none(), "The UDP-only stack exited: {result:?}");

        // Server-only TCP stack advertises T=4 after bind succeeds.
        let log = Log::default();
        let stack = &*leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));
        let result = run_ethernet(
            stack,
            &crypto,
            FakeTcpNetStack {
                log: &log,
                buffers,
                supports_client: false,
            },
            &FakeNetif,
            CheckAdvertisement(stack.matter(), Some("4")),
        );
        assert!(result.is_none(), "The TCP-enabled stack exited: {result:?}");
        assert!(log.events().contains(&"tcp listener bound"));

        // Client+server TCP stack advertises T=6 after bind succeeds.
        let log = Log::default();
        let stack = &*leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));
        let result = run_ethernet(
            stack,
            &crypto,
            FakeTcpNetStack {
                log: &log,
                buffers,
                supports_client: true,
            },
            &FakeNetif,
            CheckAdvertisement(stack.matter(), Some("6")),
        );
        assert!(result.is_none(), "The TCP-enabled stack exited: {result:?}");
        assert!(log.events().contains(&"tcp listener bound"));
    });
}

#[test]
fn operational_tcp_runner_delivers_inbound_stream_packets_to_matter_stack() {
    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();
        let buffers = leak::<TcpNetworkBuffers>().init_with(TcpNetworkBuffers::init());
        let stack = &*leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let client_rx = std::sync::Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let client_tx = std::sync::Arc::new(Mutex::new(Vec::new()));

        // Matter message over TCP: 4-byte LE length prefix (5 bytes payload) + payload
        client_rx
            .lock()
            .unwrap()
            .extend([5, 0, 0, 0, b'h', b'e', b'l', b'l', b'o']);

        let peer_addr = SocketAddr::from(([127, 0, 0, 1], 12345));
        let peers = std::sync::Arc::new(Mutex::new(std::collections::VecDeque::from([(
            peer_addr,
            MockTcpStream::new(client_rx.clone(), client_tx.clone()),
        )])));

        let net_stack = StreamTcpNetStack {
            log: &log,
            buffers,
            peers,
        };

        struct CheckPacketDrained(std::sync::Arc<Mutex<std::collections::VecDeque<u8>>>);
        impl UserTask for CheckPacketDrained {
            fn run<S, N>(
                &mut self,
                _: S,
                _: N,
            ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
            where
                S: NetStack,
                N: NetifDiag + NetChangeNotif,
            {
                let rx = self.0.clone();
                async move {
                    for _ in 0..100 {
                        if rx.lock().unwrap().is_empty() {
                            return Ok(());
                        }
                        Timer::after(Duration::from_millis(5)).await;
                    }
                    panic!("Timeout waiting for TCP packet to be drained");
                }
            }
        }

        let result = run_ethernet(
            stack,
            &crypto,
            net_stack,
            &FakeNetif,
            CheckPacketDrained(client_rx.clone()),
        );

        assert!(matches!(result, Some(Ok(()))));
        assert!(client_rx.lock().unwrap().is_empty());
        assert!(log.events().contains(&"tcp listener bound"));
    });
}

#[test]
fn non_concurrent_commissioning_hands_the_radio_over() {
    const NODE: Node = Node {
        endpoints: &[ThreadMatterStack::<0>::thread_root_endpoint()],
    };

    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<ThreadMatterStack<BUMP_SIZE>>().init_with(ThreadMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

        let handler = EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(ThreadMatterStack::<0>::root_handler(
                stack.matter(),
                &(),
                &mut rand,
            )),
        );

        let mut store = MemKvBlobStore::new();
        futures_lite::future::block_on(stack.startup(&crypto, &mut store)).unwrap();

        let kv = stack.matter().kv(store);

        let matter: &Matter<'_> = stack.matter();

        let run = stack.run_thread_no_coex(
            FakeRadio {
                log: &log,
                net_ctl: NoopWirelessNetCtl::new(NetworkType::Thread),
                mdns: BuiltinMdns::new(),
            },
            &crypto,
            (NODE, handler),
            kv,
            (),
        );

        let close = async {
            // The commissioning window is open: BLE only, and nothing on the network
            Timer::after(Duration::from_millis(200)).await;

            assert_eq!(log.events(), vec!["ble up", "gatt running"]);
            assert!(log.bound_ports().is_empty());

            // Once it is closed, there is nothing to advertise over BLE
            matter.close_comm_window(&());

            Timer::after(Duration::from_millis(200)).await;

            Ok(())
        };

        let result = futures_lite::future::block_on(async {
            let mut run = core::pin::pin!(run);
            let mut close = core::pin::pin!(close);

            match select(&mut run, &mut close).await {
                Either::First(result) => result,
                Either::Second(result) => result,
            }
        });

        result.unwrap();

        assert_eq!(
            log.events(),
            vec!["ble up", "gatt running", "ble down", "thread up"]
        );

        assert!(log.bound_ports().contains(&MATTER_PORT));
    });
}

#[test]
fn ethernet_binds_the_configured_port() {
    const PORT: u16 = 5541;

    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init_with_port(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
            PORT,
        ));

        assert_eq!(stack.matter().port(), PORT);

        let result = run_ethernet(stack, &crypto, FakeNetStack(&log), &FakeNetif, ());

        assert!(result.is_none(), "The stack exited: {result:?}");

        let ports = log.bound_ports();

        assert!(ports.contains(&PORT));
        assert!(!ports.contains(&MATTER_PORT));
    });
}

#[test]
fn ethernet_advertises_on_the_first_of_the_most_suitable_netifs() {
    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let result = run_ethernet(stack, &crypto, FakeNetStack(&log), &FakeHostNetifs, ());

        assert!(result.is_none(), "The stack exited: {result:?}");

        assert!(log
            .binds
            .lock()
            .unwrap()
            .contains(&(MDNS_PORT, IPV4_INTERFACE, IPV6_INTERFACE)));
    });
}

#[test]
fn ethernet_runs_while_the_netifs_cannot_be_listed() {
    on_big_stack(|| {
        // (failures, how long to run, whether mDNS runs by then)
        for (failures, millis, mdns) in [(usize::MAX, 300, false), (2, 5_500, true)] {
            let log = Log::default();
            let crypto = test_only_crypto();

            let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
                &TEST_DEV_DET,
                TEST_DEV_COMM,
                &TEST_DEV_ATT,
            ));

            let netif = FailingNetif(Mutex::new(failures));

            let result = run_ethernet_for(
                stack,
                &crypto,
                FakeNetStack(&log),
                &netif,
                (),
                |_| {},
                millis,
            );

            assert!(result.is_none(), "The stack exited: {result:?}");

            let ports = log.bound_ports();

            assert!(ports.contains(&MATTER_PORT));
            assert_eq!(ports.contains(&MDNS_PORT), mdns);
        }
    });
}

#[test]
fn a_window_opens_even_if_the_qr_code_cannot_be_printed() {
    let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));

    // The QR code is built in this buffer
    let buffers = stack.matter().transport().rx_buffer();
    let _rx_buf = buffers.get_immediate().unwrap();

    stack
        .open_basic_comm_window(test_only_crypto(), &())
        .unwrap();

    assert!(stack.matter().comm_window_state().is_open());

    // Only a window that cannot be opened is an error
    let result = stack.open_basic_comm_window(test_only_crypto(), &());

    assert!(
        matches!(&result, Err(err) if err.code() == CommWindowErrorCode::Busy),
        "{result:?}"
    );
}

#[test]
#[should_panic(expected = "another node")]
fn shared_mdns_panics_in_the_stack_of_another_node() {
    let log = Log::default();

    let [node, other] = [(), ()].map(|_| {
        &*leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ))
    });

    let mdns = SharedBuiltinMdns::<2>::new();

    let _ = futures_lite::future::block_on(SharedMdns::new(&mdns, node.matter()).run(
        other.matter(),
        &test_only_crypto(),
        &FakeNetStack(&log),
        &[1, 2, 3, 4, 5, 6],
        IPV4_INTERFACE,
        &[IPV6_ADDR],
        IPV6_INTERFACE,
    ));
}

/// With `send-sync` the futures of the stack are `Send`, if those of the drivers are.
#[test]
fn ethernet_runs_the_user_task() {
    on_big_stack(|| {
        // Both forms of passing it
        for bare in [true, false] {
            let log = Log::default();
            let crypto = test_only_crypto();

            let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
                &TEST_DEV_DET,
                TEST_DEV_COMM,
                &TEST_DEV_ATT,
            ));

            let net_stack = FakeNetStack(&log);
            let task = FakeUserTask(&log);

            let result = if bare {
                run_ethernet(stack, &crypto, net_stack, &FakeNetif, task)
            } else {
                let options = Options::new().user_task(task);

                run_ethernet(stack, &crypto, net_stack, &FakeNetif, options)
            };

            assert!(result.is_none(), "The stack exited: {result:?}");
            assert!(log.events().contains(&"user task"));
        }
    });
}

#[test]
fn ethernet_takes_a_gen_diag_that_borrows_the_node() {
    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = &*leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let diag = NodeDiag(stack.matter());

        let result = run_ethernet(
            stack,
            &crypto,
            FakeNetStack(&log),
            &FakeNetif,
            Options::new().gen_diag(&diag),
        );

        assert!(result.is_none(), "The stack exited: {result:?}");
    });
}

#[test]
fn ethernet_takes_a_comm_policy() {
    on_big_stack(|| {
        for reopen in [false, true] {
            let log = Log::default();
            let crypto = test_only_crypto();

            let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
                &TEST_DEV_DET,
                TEST_DEV_COMM,
                &TEST_DEV_ATT,
            ));

            // The only fabric is the one added under a fail-safe, which then expires
            let prepare = |stack: &EthMatterStack<'_, BUMP_SIZE>| {
                stack.matter().close_comm_window(&());

                stack.matter().with_state(|state| {
                    let fab_idx = state
                        .fabrics
                        .add_with_post_init(|_| Ok(()))
                        .unwrap()
                        .fab_idx();

                    state
                        .failsafe
                        .arm(
                            1,
                            0,
                            &SessionMode::Pase {
                                fab_idx: fab_idx.get(),
                            },
                            false,
                        )
                        .unwrap();
                });
            };

            let result = if reopen {
                let options = Options::new().comm_policy(&ReopenPolicy);

                run_ethernet_for(
                    stack,
                    &crypto,
                    FakeNetStack(&log),
                    &FakeNetif,
                    options,
                    prepare,
                    1500,
                )
            } else {
                run_ethernet_for(
                    stack,
                    &crypto,
                    FakeNetStack(&log),
                    &FakeNetif,
                    (),
                    prepare,
                    1500,
                )
            };

            assert!(result.is_none(), "The stack exited: {result:?}");
            assert!(!stack.matter().has_fabrics());
            assert_eq!(stack.matter().comm_window_state().is_open(), reopen);
        }
    });
}

#[cfg(feature = "send-sync")]
#[test]
#[allow(clippy::large_stack_frames)]
fn futures_are_send() {
    fn assert_send<F: Send>(_: &F) {}

    const ETH_NODE: Node = Node {
        endpoints: &[EthMatterStack::<0>::eth_root_endpoint()],
    };
    const WIFI_NODE: Node = Node {
        endpoints: &[WifiMatterStack::<0>::wifi_root_endpoint()],
    };
    const THREAD_NODE: Node = Node {
        endpoints: &[ThreadMatterStack::<0>::thread_root_endpoint()],
    };
    const WIFI_NO_NET_COMM_NODE: Node = Node {
        endpoints: &[WifiMatterStack::<0>::wifi_no_net_comm_root_endpoint()],
    };
    const THREAD_NO_NET_COMM_NODE: Node = Node {
        endpoints: &[ThreadMatterStack::<0>::thread_no_net_comm_root_endpoint()],
    };

    // What the futures borrow outlives the stacks
    let log = &*Box::leak(Box::<Log>::default());
    let crypto = test_only_crypto();

    let eth = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));
    let wifi = leak::<WifiMatterStack<BUMP_SIZE>>().init_with(WifiMatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));
    let thread = leak::<ThreadMatterStack<BUMP_SIZE>>().init_with(ThreadMatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));

    let mut rand = rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap();

    let eth_handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(EthMatterStack::<0>::root_handler(
            eth.matter(),
            &(),
            &mut rand,
        )),
    );
    let wifi_handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(WifiMatterStack::<0>::root_handler(
            wifi.matter(),
            &(),
            &mut rand,
        )),
    );
    let thread_handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(ThreadMatterStack::<0>::root_handler(
            thread.matter(),
            &(),
            &mut rand,
        )),
    );

    let eth_diag = NodeDiag(eth.matter());
    let thread_diag = NodeDiag(thread.matter());

    let eth_run = eth.run_eth(
        PreexistingEthernet::new(FakeNetStack(log), &FakeNetif, &(), BuiltinMdns::new()),
        &crypto,
        (ETH_NODE, eth_handler),
        eth.matter().kv(MemKvBlobStore::new()),
        Options::new().gen_diag(&eth_diag),
    );
    let wifi_run = wifi.run_wifi(
        PreexistingWireless::new(
            FakeNetStack(log),
            &FakeNetif,
            NoopWirelessNetCtl::new(NetworkType::Wifi),
            BuiltinMdns::new(),
            FakeGatt(log),
        ),
        &crypto,
        (WIFI_NODE, wifi_handler),
        wifi.matter().kv(MemKvBlobStore::new()),
        (),
    );
    let wifi_oper_handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(WifiMatterStack::<0>::root_handler(
            wifi.matter(),
            &(),
            &mut rand,
        )),
    );
    let wifi_oper_run = wifi.run_wifi_oper(
        PreexistingWireless::new(
            FakeNetStack(log),
            &FakeNetif,
            NoopWirelessNetCtl::new(NetworkType::Wifi),
            BuiltinMdns::new(),
            (),
        ),
        &crypto,
        (WIFI_NODE, wifi_oper_handler),
        wifi.matter().kv(MemKvBlobStore::new()),
        (),
    );
    let any = leak::<AnyMatterStack<BUMP_SIZE>>().init_with(AnyMatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));
    let any_handler = || {
        EmptyHandler.chain(
            |e, _| e == ROOT_ENDPOINT_ID,
            Async(AnyMatterStack::<0>::root_handler(
                any.matter(),
                &(),
                rs_matter_crypto::Crypto::weak_rand(&crypto).unwrap(),
            )),
        )
    };
    let any_run = any.run(
        FakeAny::new(log, NetworkType::Wifi),
        &crypto,
        (WIFI_NODE, any_handler()),
        any.matter().kv(MemKvBlobStore::new()),
        (),
    );
    let any_no_coex_run = any.run_no_coex(
        FakeAny::new(log, NetworkType::Wifi),
        &crypto,
        (WIFI_NODE, any_handler()),
        any.matter().kv(MemKvBlobStore::new()),
        (),
    );
    let any_oper_run = any.run_oper(
        FakeAny::new(log, NetworkType::Wifi),
        &crypto,
        (WIFI_NODE, any_handler()),
        any.matter().kv(MemKvBlobStore::new()),
        (),
    );
    let thread_run = thread.run_thread_no_coex(
        FakeRadio {
            log,
            net_ctl: NoopWirelessNetCtl::new(NetworkType::Thread),
            mdns: BuiltinMdns::new(),
        },
        &crypto,
        (THREAD_NODE, thread_handler),
        thread.matter().kv(MemKvBlobStore::new()),
        Options::new().user_task(()).gen_diag(&thread_diag),
    );
    let thread_oper_handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(ThreadMatterStack::<0>::root_handler(
            thread.matter(),
            &(),
            &mut rand,
        )),
    );
    let thread_oper_run = thread.run_thread_oper(
        PreexistingWireless::new(
            FakeNetStack(log),
            &FakeNetif,
            NoopWirelessNetCtl::new(NetworkType::Thread),
            BuiltinMdns::new(),
            (),
        ),
        &crypto,
        (THREAD_NODE, thread_oper_handler),
        thread.matter().kv(MemKvBlobStore::new()),
        (),
    );

    let wifi_no_net_comm_handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(WifiMatterStack::<0>::root_handler(
            wifi.matter(),
            &(),
            &mut rand,
        )),
    );
    let wifi_no_net_comm_run = wifi.run_wifi_no_net_comm(
        PreexistingWireless::new(
            FakeNetStack(log),
            &FakeNetif,
            FakeWirelessDiag,
            BuiltinMdns::new(),
            (),
        ),
        &crypto,
        (WIFI_NO_NET_COMM_NODE, wifi_no_net_comm_handler),
        wifi.matter().kv(MemKvBlobStore::new()),
        (),
    );
    let thread_no_net_comm_handler = EmptyHandler.chain(
        |e, _| e == ROOT_ENDPOINT_ID,
        Async(ThreadMatterStack::<0>::root_handler(
            thread.matter(),
            &(),
            &mut rand,
        )),
    );
    let thread_no_net_comm_run = thread.run_thread_no_net_comm(
        PreexistingWireless::new(
            FakeNetStack(log),
            &FakeNetif,
            FakeWirelessDiag,
            BuiltinMdns::new(),
            (),
        ),
        &crypto,
        (THREAD_NO_NET_COMM_NODE, thread_no_net_comm_handler),
        thread.matter().kv(MemKvBlobStore::new()),
        (),
    );

    assert_send(&eth_run);
    assert_send(&wifi_run);
    assert_send(&wifi_oper_run);
    assert_send(&wifi_no_net_comm_run);
    assert_send(&any_run);
    assert_send(&any_no_coex_run);
    assert_send(&any_oper_run);
    assert_send(&thread_run);
    assert_send(&thread_oper_run);
    assert_send(&thread_no_net_comm_run);
}

#[derive(Clone)]
struct FailingTcpNetStack<'a>(&'a Log);

impl<'a> NetStack for FailingTcpNetStack<'a> {
    type Socket<'s>
        = FakeSocket<'a>
    where
        Self: 's;

    fn bind(
        &self,
        addr: SocketAddr,
        ipv4_interface: Ipv4Addr,
        ipv6_interface: u32,
    ) -> impl Future<Output = Result<Self::Socket<'_>, NetworkError>> + MaybeSend {
        self.0
            .binds
            .lock()
            .unwrap()
            .push((addr.port(), ipv4_interface, ipv6_interface));

        ready(Ok(FakeSocket(self.0)))
    }

    fn tcp(&self) -> Option<impl NetTcpStack + '_> {
        Some(self)
    }
}

impl<'a> NetTcpStack for FailingTcpNetStack<'a> {
    type Tcp<'s>
        = NoTcp
    where
        Self: 's;

    fn bind(
        &self,
        _addr: SocketAddr,
    ) -> impl Future<Output = Result<Self::Tcp<'_>, NetworkError>> + MaybeSend {
        self.0.event("tcp bind failed");
        ready(Err(NetworkErrorCode::ResourceExhausted.into()))
    }
}

#[test]
fn ethernet_continues_udp_only_when_tcp_bind_fails() {
    on_big_stack(|| {
        let log = Log::default();
        let crypto = test_only_crypto();

        let stack = leak::<EthMatterStack<BUMP_SIZE>>().init_with(EthMatterStack::init(
            &TEST_DEV_DET,
            TEST_DEV_COMM,
            &TEST_DEV_ATT,
        ));

        let result = run_ethernet(
            stack,
            &crypto,
            FailingTcpNetStack(&log),
            &FakeNetif,
            FakeUserTask(&log),
        );

        assert!(result.is_none(), "The stack exited: {result:?}");
        assert!(log.events().contains(&"tcp bind failed"));
        assert!(log.events().contains(&"user task"));
    });
}

#[test]
fn mock_tcp_read_wakes_when_bytes_are_pushed() {
    futures_lite::future::block_on(async {
        let rx = std::sync::Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let tx = std::sync::Arc::new(Mutex::new(Vec::new()));
        let mut stream = MockTcpStream::new(rx, tx);
        let push_stream = stream.clone();

        let read_fut = async {
            let (mut reader, _) = stream.split();
            let mut buf = [0u8; 8];
            let n = reader.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"wake");
        };

        let push_fut = async {
            Timer::after(Duration::from_millis(10)).await;
            push_stream.push_rx(b"wake");
        };

        let work = core::pin::pin!(async {
            futures_lite::future::zip(read_fut, push_fut).await;
        });
        let timeout = core::pin::pin!(Timer::after(Duration::from_millis(200)));

        match select(work, timeout).await {
            Either::First(()) => {}
            Either::Second(()) => panic!("MockTcpRead::read timed out waiting for pushed bytes"),
        }
    });
}
