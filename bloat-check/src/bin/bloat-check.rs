/*
 *
 *    Copyright (c) 2025-2027 Project CHIP Authors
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

//! This is a specially-crafted executable suitable for checking the code and memory size of `rs-matter`.
//!
//! RAM specifics:
//! - An attempt is made to allocate all memory - including the futures themselves - in `.bss`
//!   rather than on-stack so that bloaty can detect and report realistic figures;
//! - The `rs-matter` stack is configured with BTP and wireless enabled so that the memory of those
//!   and the wireless network storage is counted towards code size and memory usage;
//! - The `rs-matter` stack uses the built-in mDNS responder;
//! - There is a fake persister memory, so that any memory used by a persister is counted as well.
//!
//! Code specifics:
//! - The executable is heavily optimized for size.
//!
//! What is NOT counted towards code and memory size are the following device-specific stacks:
//! - The UDP/IP stack;
//! - The Wifi (or Thread) stack below the IP stack;
//! - The BLE GATT stack.
//!
//! These are not counted because they are highly platform-specific and vary in size
//! depending on the used platform and stack.
//! Accounting for those can be done in downstream projects, like `rs-matter-embassy` and `esp-idf-matter`
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![recursion_limit = "256"]

use core::future::Future;
use core::mem::size_of_val;
#[cfg(target_os = "none")]
use core::mem::MaybeUninit;
use core::ops::ControlFlow;

// Logging - `defmt` for embedded targets, `log` for others
#[cfg(target_os = "none")]
use defmt::{info, unwrap};
#[cfg(not(target_os = "none"))]
use log::info;

// Always use embassy executor for all targets
#[cfg(not(target_arch = "riscv32"))]
use embassy_executor::Executor;
#[cfg(target_arch = "riscv32")]
use esp_rtos::embassy::Executor;

use rs_matter::crypto::backend::rustcrypto::RustCrypto;
use rs_matter::crypto::{Crypto, Rng, WeakTestOnlyRand};
use rs_matter::dm::clusters::app::on_off::NoLevelControl;
use rs_matter::dm::clusters::app::on_off::{self, test::TestOnOffDeviceLogic, OnOffHooks};
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _, DescHandler};
use rs_matter::dm::clusters::net_comm::{
    NetCtl, NetCtlError, NetworkScanInfo, NetworkType, WirelessCreds,
};
use rs_matter::dm::clusters::wifi_diag::{
    SecurityTypeEnum, WiFiVersionEnum, WifiDiag, WirelessDiag,
};
use rs_matter::dm::devices::test::{DAC_PRIVKEY, TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::devices::DEV_TYPE_ON_OFF_LIGHT;
use rs_matter::dm::endpoints;
use rs_matter::dm::endpoints::WifiSysHandler;
use rs_matter::dm::networks::wireless::{
    NetCtlState, NetCtlStateMutex, NetCtlWithStatusImpl, WifiNetworks,
};
use rs_matter::dm::networks::NetChangeNotif;
use rs_matter::dm::{Async, Dataver, DmError, Endpoint, FnMatcher, Node, RunError};
use rs_matter::error::Error;
use rs_matter::im::{InteractionModel, InteractionModelState};
use rs_matter::pairing::qr::QrTextType;
use rs_matter::pairing::DiscoveryCapabilities;
use rs_matter::persist::{DummyKvBlobStore, SharedKvBlobStore};
use rs_matter::respond::DefaultResponder;
use rs_matter::sc::pase::MAX_COMM_WINDOW_TIMEOUT_SECS;
use rs_matter::tlv::Nullable;
use rs_matter::transport::network::btp::Btp;
use rs_matter::transport::network::mdns::builtin::{BuiltinMdns, Host};
use rs_matter::transport::network::{
    Address, ChainedNetwork, Ipv4Addr, Ipv6Addr, NetworkError, NetworkReceive, NetworkSend,
    NoNetwork,
};
use rs_matter::transport::MatterBuffers;
use rs_matter::utils::init::{init, Init, InitMaybeUninit};
use rs_matter::utils::sync::blocking::Mutex;
use rs_matter::utils::sync::MaybeSend;
use rs_matter::{clusters, devices, handler_chain_type, root_endpoint, Matter, MATTER_PORT};

// Baremetal entry point macro depending on target
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m_rt::entry as main;
#[cfg(all(target_arch = "riscv32", target_os = "none"))]
use hal::main;

// Baremetal panic handler
#[cfg(target_os = "none")]
use panic_rtt_target as _;

// Baremetal hal
#[cfg(target_os = "none")]
use hal as _;

// Baremetal allocator
#[cfg(target_os = "none")]
#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();

// A macro to create static variables in `.bss` using `static_cell::StaticCell`
macro_rules! mk_static {
    ($t:ty) => {{
        static STATIC_CELL: static_cell::StaticCell<$t> = static_cell::StaticCell::new();
        #[deny(unused_attributes)]
        let x = STATIC_CELL.uninit();
        x
    }};
    ($t:ty,$val:expr) => {{
        static STATIC_CELL: static_cell::StaticCell<$t> = static_cell::StaticCell::new();
        #[deny(unused_attributes)]
        let x = STATIC_CELL.uninit().write($val);
        x
    }};
}

// An `unwrap!` polyfill when `defmt` is not available
#[cfg(not(target_os = "none"))]
#[collapse_debuginfo(yes)]
macro_rules! unwrap {
    ($arg:expr) => {
        match $arg {
            ::core::result::Result::Ok(t) => t,
            ::core::result::Result::Err(e) => {
                ::core::panic!("unwrap of `{}` failed: {:?}", ::core::stringify!($arg), e);
            }
        }
    };
    ($arg:expr, $($msg:expr),+ $(,)? ) => {
        match $arg {
            ::core::result::Result::Ok(t) => t,
            ::core::result::Result::Err(e) => {
                ::core::panic!("unwrap of `{}` failed: {}: {:?}", ::core::stringify!($arg), ::core::format_args!($($msg,)*), e);
            }
        }
    }
}

/// One large struct holding the entire Matter stack state
struct MatterStack<'a> {
    matter: Matter<'a>,
    buffers: MatterBuffers,
    // The data model's consolidated state: subscriptions table and events queue.
    state: InteractionModelState,
    // The networks store of the Wifi interface, lent (`&mut`) to its Network
    // Commissioning handler.
    networks: WifiNetworks<3>,
    net_ctl_state: NetCtlStateMutex,
    btp: Btp,
}

impl<'a> MatterStack<'a> {
    /// Return an in-place initializer for the Matter stack
    fn init() -> impl Init<Self> {
        init!(Self {
            matter <- Matter::init(
                &TEST_DEV_DET,
                TEST_DEV_COMM,
                &TEST_DEV_ATT,
                MATTER_PORT,
            ),
            buffers <- MatterBuffers::init(),
            state <- InteractionModelState::init(),
            networks <- WifiNetworks::init(),
            net_ctl_state <- NetCtlState::init_with_mutex(),
            btp <- Btp::init(),
        })
    }
}

// Fully spelled-out types for everything which is passed down as arguments to `embassy-executor` tasks
// Necessary, because `embassy-executor` doesn't grok generics

type AppNetCtl<'a> = NetCtlWithStatusImpl<'a, FakeWifi>;
type AppTransport<'a> = ChainedNetwork<FakeUdp, &'a Btp, fn(&Address) -> bool>;
type AppDmHandler<'a> = handler_chain_type!(
    FnMatcher => Async<on_off::HandlerAdaptor<on_off::OnOffHandler<'a, TestOnOffDeviceLogic, NoLevelControl>>>,
    FnMatcher => Async<desc::HandlerAdaptor<DescHandler<'a>>>
    | WifiSysHandler<'a, &'a mut WifiNetworks<3>, &'a AppNetCtl<'a>>
);
type AppCrypto = RustCrypto<'static, WeakTestOnlyRand>;
// A nameable no-op `KvBlobStoreAccess` for the static `#[task]` aliases below: a
// `SharedKvBlobStore` over a `DummyKvBlobStore` with an empty (`KB = 0`) scratch buffer.
// The real per-app buffer lives inside `Matter` (counted in the "Matter" line above), so
// `KB = 0` here keeps this probe from double-counting it.
type AppKvBuf = Mutex<[u8; 0]>;
type AppKv = SharedKvBlobStore<'static, DummyKvBlobStore, 0>;
type AppInteractionModel<'a> = InteractionModel<
    'a,
    &'a AppCrypto,
    MatterBuffers,
    (Node<'a>, &'a AppDmHandler<'a>),
    &'static AppKv,
>;
type AppResponder<'d, 'a> = DefaultResponder<
    'd,
    'a,
    &'a AppCrypto,
    MatterBuffers,
    (Node<'a>, &'a AppDmHandler<'a>),
    &'static AppKv,
>;

#[cfg_attr(target_os = "none", main)]
fn main() -> ! {
    #[cfg(target_os = "none")]
    rtt_target::rtt_init_defmt!(rtt_target::ChannelMode::NoBlockSkip, 2048);
    #[cfg(not(target_os = "none"))]
    unwrap!(simple_logger::init_with_env());

    info!("Starting bloat check app...");

    // `rs-matter` uses the `x509` crate which (still) needs a few kilos of heap space
    #[cfg(target_os = "none")]
    {
        const HEAP_SIZE: usize = 4096;

        static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE) }
    }

    #[cfg(target_arch = "riscv32")]
    {
        use hal;

        let p = hal::init(hal::Config::default());

        esp_rtos::start(
            hal::timer::timg::TimerGroup::new(p.TIMG0).timer0,
            hal::interrupt::software::SoftwareInterruptControl::new(p.SW_INTERRUPT)
                .software_interrupt0,
        );
    }

    //
    // Create the Matter stack statically in `.bss` using emplacement initialization
    // which does not take space in `.rodata`.
    //
    // Otherwise, the initial state of the (large) `MatterStack` struct will be captured in `.rodata`
    // affecting flash size, as it is not all-zeroes
    //

    info!("===================================================");
    info!("Memory usage report");

    let stack = mk_static!(MatterStack<'static>).init_with(MatterStack::init());

    let mut stack_total = 0;

    report_size("Matter", size_of_val(&stack.matter), &mut stack_total);
    report_size("Buffers", size_of_val(&stack.buffers), &mut stack_total);
    report_size(
        "Subscriptions",
        size_of_val(stack.state.subscriptions()),
        &mut stack_total,
    );
    report_size(
        "Events",
        size_of_val(stack.state.events()),
        &mut stack_total,
    );
    report_size("Networks", size_of_val(&stack.networks), &mut stack_total);
    report_size(
        "NetCtl state",
        size_of_val(&stack.net_ctl_state),
        &mut stack_total,
    );
    report_size("BTP", size_of_val(&stack.btp), &mut stack_total);
    // The KV/persister scratch buffer now lives inside `Matter` (feature-sized via the
    // `kv-blob-store-NNNN` features), so it is already included in the "Matter" line above.

    report_subtotal_size("TOTAL MATTER STACK ", stack_total);

    //
    // Now create all types that do borrow the stack
    //

    let mut aux_total = 0;

    // The Wifi network controller with a fake underlying Wifi implementation
    let net_ctl = &*mk_static!(
        AppNetCtl,
        NetCtlWithStatusImpl::new(&stack.net_ctl_state, FakeWifi)
    );

    report_size("Network controller", size_of_val(net_ctl), &mut aux_total);

    // The operational Wifi connection manager is now driven from inside
    // `InteractionModel::run` (no separate task); its footprint shows up under the data
    // model future below.

    let crypto = &*mk_static!(
        AppCrypto,
        RustCrypto::new(WeakTestOnlyRand::new_default(), DAC_PRIVKEY)
    );

    let mut rand = unwrap!(crypto.weak_rand());

    // A real app gets its `KvBlobStoreAccess` from `Matter::kv(store)`, but that returns an
    // unnameable `impl KvBlobStoreAccess`, which the static `#[task]` aliases above can't
    // name. This bloat probe fakes persistence anyway, so build a nameable `SharedKvBlobStore`
    // over a `DummyKvBlobStore` with an empty buffer; the data model holds it as `&'a K`.
    let kv_buf = mk_static!(AppKvBuf, Mutex::new([0u8; 0]));
    let kv = &*mk_static!(AppKv, SharedKvBlobStore::new(DummyKvBlobStore, kv_buf));

    // A Wireless handler with a sample app cluster (on-off)
    let handler = mk_static!(
        AppDmHandler,
        data_model(
            &stack.matter,
            rand,
            on_off::OnOffHandler::new_standalone(
                Dataver::new_rand(&mut rand),
                1,
                rs_matter::persist::VENDOR_KEYS_START + 0x10,
                TestOnOffDeviceLogic::new(true),
            ),
            &mut stack.networks,
            net_ctl,
            net_ctl,
        )
    );

    report_size("DM Handler size", size_of_val(&*handler), &mut aux_total);

    // Data Model. Its `run` drives the operational Wifi connection manager of
    // the Network Commissioning handler (no separate manager task).
    let im = &*mk_static!(
        AppInteractionModel,
        InteractionModel::new(
            &stack.matter,
            crypto,
            &stack.buffers,
            (NODE, handler),
            kv,
            &stack.state,
        )
    );

    report_size("Interaction Model", size_of_val(im), &mut aux_total);

    let mdns = mk_static!(BuiltinMdns, BuiltinMdns::new());

    report_size("mDNS responder", size_of_val(&*mdns), &mut aux_total);

    let transport_send = mk_static!(
        AppTransport<'static>,
        ChainedNetwork::new(Address::is_udp, FakeUdp, &stack.btp)
    );

    report_size(
        "Transport send",
        size_of_val(&*transport_send),
        &mut aux_total,
    );

    let transport_recv = mk_static!(
        AppTransport<'static>,
        ChainedNetwork::new(Address::is_udp, FakeUdp, &stack.btp)
    );

    report_size(
        "Transport receive",
        size_of_val(&*transport_recv),
        &mut aux_total,
    );

    // A default responder
    let responder = mk_static!(AppResponder, DefaultResponder::new(im));

    report_size("Responder", size_of_val(&*responder), &mut aux_total);

    let executor = mk_static!(Executor, Executor::new());

    report_size("Executor", size_of_val(&*executor), &mut aux_total);

    report_subtotal_size("TOTAL AUXILLIARY", aux_total);

    //
    // Schedule all futures into embassy-executor
    // This way, they will be moved into `.bss` as well
    //

    let mut fut_total = 0;

    report_size(
        "Respond tasks",
        size_of_val(&respond_task_fut(responder, 0)) * 4,
        &mut fut_total,
    );
    report_size(
        "Respond busy tasks",
        size_of_val(&respond_busy_task_fut(responder, 0)) * 2,
        &mut fut_total,
    );
    report_size("IM task", size_of_val(&im_task_fut(im)), &mut fut_total);
    report_size(
        "mDNS task",
        size_of_val(&mdns_task_fut(mdns, &stack.matter, crypto)),
        &mut fut_total,
    );
    report_size(
        "BTP task",
        size_of_val(&btp_task_fut(&stack.btp)),
        &mut fut_total,
    );
    report_size(
        "Transport task",
        size_of_val(&transport_task_fut(
            &stack.matter,
            crypto,
            transport_send,
            transport_recv,
        )),
        &mut fut_total,
    );

    report_subtotal_size("TOTAL FUTURES", fut_total);

    report_total_size(stack_total + aux_total + fut_total);

    info!("===================================================");

    if !stack.matter.has_fabrics() {
        // If the device is not commissioned yet, print the QR text and code to the console
        // and enable basic commissioning

        unwrap!(stack
            .matter
            .print_standard_qr_text(DiscoveryCapabilities::IP));
        unwrap!(stack
            .matter
            .print_standard_qr_code(QrTextType::Unicode, DiscoveryCapabilities::IP));

        unwrap!(stack
            .matter
            .open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, crypto, &()));
    }

    executor.run(|spawner| {
        spawner.spawn(unwrap!(respond_busy_task(responder, 1)));
        spawner.spawn(unwrap!(respond_busy_task(responder, 0)));
        spawner.spawn(unwrap!(respond_task(responder, 3)));
        spawner.spawn(unwrap!(respond_task(responder, 2)));
        spawner.spawn(unwrap!(respond_task(responder, 1)));
        spawner.spawn(unwrap!(respond_task(responder, 0)));
        spawner.spawn(unwrap!(im_task(im)));
        spawner.spawn(unwrap!(mdns_task(mdns, &stack.matter, crypto)));
        spawner.spawn(unwrap!(btp_task(&stack.btp)));
        spawner.spawn(unwrap!(transport_task(
            &stack.matter,
            crypto,
            transport_send,
            transport_recv
        )));
    });
}

#[inline(always)]
fn respond_task_fut<'d, 'a>(
    responder: &'a AppResponder<'d, 'a>,
    handler_id: u8,
) -> impl Future<Output = Result<(), RunError>> + 'a {
    responder.responder().handle(handler_id)
}

#[embassy_executor::task(pool_size = 4)]
async fn respond_task(responder: &'static AppResponder<'static, 'static>, handler_id: u8) {
    info!("Starting responder task {}...", handler_id);
    unwrap!(respond_task_fut(responder, handler_id).await);
}

#[inline(always)]
fn respond_busy_task_fut<'d, 'a>(
    responder: &'a AppResponder<'d, 'a>,
    handler_id: u8,
) -> impl Future<Output = Result<(), RunError>> + 'a {
    responder.busy_responder().handle(handler_id)
}

#[embassy_executor::task(pool_size = 2)]
async fn respond_busy_task(responder: &'static AppResponder<'static, 'static>, handler_id: u8) {
    info!("Starting busy responder task {}...", handler_id);
    unwrap!(respond_busy_task_fut(responder, handler_id).await);
}

#[inline(always)]
fn im_task_fut<'a>(
    im: &'a AppInteractionModel<'a>,
) -> impl Future<Output = Result<(), RunError>> + 'a {
    im.run()
}

#[embassy_executor::task]
async fn im_task(im: &'static AppInteractionModel<'static>) {
    info!("Starting DM task...");
    unwrap!(im_task_fut(im).await);
}

#[inline(always)]
fn mdns_task_fut<'a, C: Crypto + 'a>(
    mdns: &'a mut BuiltinMdns,
    matter: &'a Matter<'a>,
    crypto: C,
) -> impl Future<Output = Result<(), NetworkError>> + 'a {
    mdns.run(
        FakeUdp,
        FakeUdp,
        &Host {
            hostname: "rs-matter-bloat-check",
            ip: Ipv4Addr::LOCALHOST,
            ipv6: &[Ipv6Addr::LOCALHOST],
        },
        Some(Ipv4Addr::LOCALHOST),
        Some(0),
        matter,
        crypto,
    )
}

#[embassy_executor::task]
async fn mdns_task(
    mdns: &'static mut BuiltinMdns,
    matter: &'static Matter<'static>,
    crypto: &'static AppCrypto,
) {
    info!("Starting mDNS task...");
    unwrap!(mdns_task_fut(mdns, matter, crypto).await);
}

#[inline(always)]
fn btp_task_fut<'a>(_btp: &'a Btp) -> impl Future<Output = Result<(), Error>> + 'a {
    core::future::pending()
}

#[embassy_executor::task]
async fn btp_task(btp: &'static Btp) {
    info!("Starting BTP task...");
    unwrap!(btp_task_fut(btp).await);
}

#[inline(always)]
fn transport_task_fut<'a>(
    matter: &'a Matter<'a>,
    crypto: &'a AppCrypto,
    transport_send: &'a mut AppTransport<'static>,
    transport_recv: &'a mut AppTransport<'static>,
) -> impl Future<Output = Result<(), NetworkError>> + 'a {
    matter.run(crypto, transport_send, transport_recv, NoNetwork)
}

#[embassy_executor::task]
async fn transport_task(
    matter: &'static Matter<'static>,
    crypto: &'static AppCrypto,
    transport_send: &'static mut AppTransport<'static>,
    transport_recv: &'static mut AppTransport<'static>,
) {
    info!("Starting transport task...");
    unwrap!(transport_task_fut(matter, crypto, transport_send, transport_recv).await);
}

/// Report the size of an item and accumulate it into `total`
fn report_size(for_item: &str, size: usize, total: &mut usize) {
    *total += size;

    #[cfg(target_os = "none")]
    info!("[{} = {} B]", for_item, size);
    #[cfg(not(target_os = "none"))]
    info!("[{:20} = {:6} B]", for_item, size);
}

/// Report a subtotal size
fn report_subtotal_size(for_item: &str, subtotal_size: usize) {
    #[cfg(target_os = "none")]
    info!("({} = {} B)", for_item, subtotal_size);
    #[cfg(not(target_os = "none"))]
    info!("({:20} = {:6} B)", for_item, subtotal_size);
}

/// Report the total size
fn report_total_size(total_size: usize) {
    #[cfg(target_os = "none")]
    info!("(:GRAND TOTAL BSS: = {} B)", total_size);
    #[cfg(not(target_os = "none"))]
    info!("({:20} = {:6} B)", ":GRAND TOTAL BSS:", total_size);
}

/// The Node meta-data describing our Matter device.
const NODE: Node<'static> = Node {
    endpoints: &[
        root_endpoint!(wifi),
        Endpoint::new(
            1,
            devices!(DEV_TYPE_ON_OFF_LIGHT),
            clusters!(
                desc::DescHandler::CLUSTER,
                on_off::test::TestOnOffDeviceLogic::CLUSTER
            ),
        ),
    ],
};

/// The Data Model handler for our Matter device.
/// The handler is the root endpoint 0 handler plus the on-off handler and its descriptor.
fn data_model<'a>(
    matter: &'a Matter<'a>,
    mut rand: impl Rng + Copy,
    on_off: on_off::OnOffHandler<'a, TestOnOffDeviceLogic, NoLevelControl>,
    networks: &'a mut WifiNetworks<3>,
    wifi_diag: &'a dyn WifiDiag,
    net_ctl: &'a AppNetCtl,
) -> AppDmHandler<'a> {
    endpoints::WifiSysHandlerBuilder::new(networks, net_ctl, wifi_diag)
        .build(matter, rand)
        .chain(
            |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
            Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
        )
        .chain(
            |e, c| e == 1 && c == TestOnOffDeviceLogic::CLUSTER.id,
            Async(on_off::HandlerAdaptor(on_off)),
        )
}

/// A fake UDP implementation
struct FakeUdp;

impl NetworkReceive for FakeUdp {
    fn wait_available(&mut self) -> impl Future<Output = Result<(), NetworkError>> {
        core::future::pending()
    }

    fn recv_from(
        &mut self,
        _buffer: &mut [u8],
    ) -> impl Future<Output = Result<(usize, Address), NetworkError>> {
        core::future::pending()
    }
}

impl NetworkSend for FakeUdp {
    fn send_to(
        &mut self,
        _buffer: &[u8],
        _addr: Address,
    ) -> impl Future<Output = Result<(), NetworkError>> {
        core::future::ready(Ok(()))
    }
}

/// A fake Wifi implemewntation
struct FakeWifi;

impl NetCtl for FakeWifi {
    fn net_type(&self) -> NetworkType {
        NetworkType::Wifi
    }

    fn scan<F>(
        &self,
        _network: Option<&[u8]>,
        _f: F,
    ) -> impl Future<Output = Result<(), NetCtlError>>
    where
        F: FnMut(&NetworkScanInfo) -> ControlFlow<()> + MaybeSend,
    {
        core::future::pending()
    }

    fn connect(&self, _creds: &WirelessCreds) -> impl Future<Output = Result<(), NetCtlError>> {
        core::future::pending()
    }
}

impl NetChangeNotif for FakeWifi {
    fn wait_changed(&self) -> impl Future<Output = ()> {
        core::future::pending()
    }
}

impl WirelessDiag for FakeWifi {}

impl WifiDiag for FakeWifi {
    fn bssid(
        &self,
        f: &mut dyn FnMut(Option<&[u8]>) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        f(None)
    }

    fn security_type(&self) -> Result<Nullable<SecurityTypeEnum>, DmError> {
        Ok(Nullable::none())
    }

    fn wi_fi_version(&self) -> Result<Nullable<WiFiVersionEnum>, DmError> {
        Ok(Nullable::none())
    }

    fn channel_number(&self) -> Result<Nullable<u16>, DmError> {
        Ok(Nullable::none())
    }

    fn rssi(&self) -> Result<Nullable<i8>, DmError> {
        Ok(Nullable::none())
    }
}
