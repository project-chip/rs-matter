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

//! A dedicated Matter device for ConnectedHomeIP YAML integration tests.
//! Implements On/Off and Unit Testing clusters over Ethernet.

#![recursion_limit = "256"]

use core::pin::pin;

use std::net::UdpSocket;

use async_signal::{Signal, Signals};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;

use futures_lite::StreamExt;

use log::{info, trace, warn};

use rand::Rng;

use rs_matter::bdx::{Bdx, BdxDownloadInitiator, PROTO_ID_BDX};
use rs_matter::crypto::{default_crypto, Crypto, CryptoSensitive, Digest};
use rs_matter::dm::clusters::acl::{self, ClusterHandler as _};
use rs_matter::dm::clusters::adm_comm::{self, ClusterHandler as _};
use rs_matter::dm::clusters::app::level_control::LevelControlHooks;
use rs_matter::dm::clusters::app::on_off::test::TestOnOffDeviceLogic;
use rs_matter::dm::clusters::app::on_off::{self, OnOffHandler, OnOffHooks};
use rs_matter::dm::clusters::basic_info::{
    BasicInfoConfig, DeviceLocationConfig, PairingHintFlags, ProductAppearance, ProductColor,
    ProductFinish, CLUSTER_DEVICE_LOCATION as BASIC_INFO_CLUSTER_DEVICE_LOCATION,
};
use rs_matter::dm::clusters::binding::{self, BindingHandler, Bindings};
use rs_matter::dm::clusters::decl::scenes_management::FULL_CLUSTER as SCENES_FULL_CLUSTER;
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _};
use rs_matter::dm::clusters::diag_logs::{self, DiagLogs, DiagLogsHandler, IntentEnum};
use rs_matter::dm::clusters::eth_diag::{self, ClusterHandler as _};
use rs_matter::dm::clusters::fixed_label::{self, FixedLabelEntry, FixedLabelHandler};
use rs_matter::dm::clusters::gen_comm::{self, ClusterHandler as _};
use rs_matter::dm::clusters::gen_diag::{self, ClusterHandler as _, GenDiag};
use rs_matter::dm::clusters::groupcast::{self, ClusterHandler as _, GroupcastHandler};
use rs_matter::dm::clusters::groups::{self, ClusterHandler as _};
use rs_matter::dm::clusters::grp_key_mgmt::{self, ClusterHandler as _};
use rs_matter::dm::clusters::icd_mgmt::{IcdModeConfig, LitIcd, LitIcdMgmtHandler};
use rs_matter::dm::clusters::identify::{self, IdentifyHandler};
use rs_matter::dm::clusters::mode::{
    laundry_washer_mode, Mode, ModeChangeError, ModeHandler, ModeHooks, ModeId, ModeTag,
};
use rs_matter::dm::clusters::net_comm;
use rs_matter::dm::clusters::noc::{self, ClusterHandler as _};
use rs_matter::dm::clusters::ota_prov::{
    ClusterAsyncHandler, DownloadProtocolEnum, OtaBdxHandler, OtaImageMeta, OtaImages,
    OtaImagesRegistry, OtaProviderHandler, OtaQueryOutcome, OtaRequestorId, StatusEnum,
};
use rs_matter::dm::clusters::ota_req::{
    parse_bdx_url, ClusterHandler as _, OtaRequestorHandler, OtaState, Provider, Providers,
    OTA_MAX_BLOCK_SIZE,
};
use rs_matter::dm::clusters::power_source::{self, PowerSourceConfig, PowerSourceHandler};
use rs_matter::utils::futures::{select, select4, Coalesce};

/// A second wired supply, modeled as powering EP1 specifically. Exists so the
/// fixture mirrors upstream `all-clusters-app`'s shape of a PowerSource
/// instance on EP1 - which `Test_TC_PS_2_1` hardcodes as its target endpoint
/// (the YAML's `config.endpoint` is not overridable by the harness).
/// `order: 1` keeps the per-node ordering distinct as the spec requires.
const POWER_SOURCE_EP1: PowerSourceConfig = PowerSourceConfig {
    order: 1,
    description: "Auxiliary",
    endpoint_list: &[1],
    ..PowerSourceConfig::MAINS
};
use core::cell::Cell;
use rs_matter::dm::clusters::scenes::{ScenesHandler, ScenesState};
use rs_matter::dm::clusters::sw_diag::SoftwareFault;
use rs_matter::dm::clusters::time_sync::{
    self, ClusterHandler as _, TimeSyncHandler, TimeZoneStore,
};
use rs_matter::dm::clusters::unit_testing::{
    ClusterHandler as _, UnitTestingHandler, UnitTestingHandlerData,
};
use rs_matter::dm::clusters::user_label::{self, UserLabelHandler, UserLabels};
use rs_matter::dm::devices::test::{DAC_PRIVKEY, TEST_DEV_ATT, TEST_DEV_DET};
use rs_matter::dm::devices::{
    DEV_TYPE_ON_OFF_LIGHT, DEV_TYPE_OTA_PROVIDER, DEV_TYPE_OTA_REQUESTOR, DEV_TYPE_POWER_SOURCE,
    DEV_TYPE_ROOT_NODE,
};
use rs_matter::dm::endpoints::{self, ROOT_ENDPOINT_ID};
use rs_matter::dm::networks::SysNetifs;
use rs_matter::dm::{
    Async, AttrChangeNotifier, Cluster, DataModel, Dataver, DeviceType, DmError, Endpoint,
    EventEmitter, Node, SemanticTag,
};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::im::PROTO_ID_INTERACTION_MODEL;
use rs_matter::im::{ImStatusErrorCode, InteractionModel, InteractionModelState};
use rs_matter::ota::{OtaImageHeader, OTA_IMAGE_DIGEST_SHA256};
use rs_matter::pairing::qr::QrTextType;
use rs_matter::pairing::DiscoveryCapabilities;
use rs_matter::persist::KvBlobStoreAccess;
use rs_matter::respond::{ChainedExchangeHandler, Responder};
use rs_matter::sc::pase::MAX_COMM_WINDOW_TIMEOUT_SECS;
use rs_matter::sc::ExchangeInitiator as _;
use rs_matter::sc::SecureChannel;
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::MatterBuffers;
use rs_matter::utils::init::InitMaybeUninit;
use rs_matter::utils::sync::blocking::Mutex;
use rs_matter::utils::sync::Notification;
use rs_matter::{clusters, devices, Matter};

use static_cell::StaticCell;

#[path = "../common/mdns.rs"]
mod mdns;

#[path = "../common/args.rs"]
mod args;

#[path = "../common/logging.rs"]
mod logging;

#[path = "../common/pipe.rs"]
mod pipe;

use pipe::run_app_pipe_actions;

// Statically allocate in BSS the bigger objects
// `rs-matter` supports efficient initialization of BSS objects (with `init`)
// as well as just allocating the objects on-stack or on the heap.
static MATTER: StaticCell<Matter> = StaticCell::new();
static BUFFERS: StaticCell<MatterBuffers<20>> = StaticCell::new();
#[cfg(feature = "test-tcp")]
static TCP_BUFFERS: StaticCell<rs_matter::transport::network::tcp::TcpNetworkBuffers> =
    StaticCell::new();
static UNIT_TESTING_DATA: StaticCell<Mutex<UnitTestingHandlerData>> = StaticCell::new();
static GEN_DIAG: StaticCell<TestEventTriggerDiag> = StaticCell::new();
static ICD: StaticCell<LitIcd> = StaticCell::new();
const SCENES_CAPACITY: usize = 16;
// Scenes Management is mandatory for the On/Off Light device type, so both
// light endpoints host it. The scene table is per-endpoint, hence one state
// per endpoint rather than a shared one.
static SCENES_STATE_1: StaticCell<ScenesState<SCENES_CAPACITY>> = StaticCell::new();
static SCENES_STATE_2: StaticCell<ScenesState<SCENES_CAPACITY>> = StaticCell::new();
// UserLabel registry — host endpoints and labels-per-endpoint counts
// match `data_model`'s `UserLabelHandler<'_, E, N>` parameterisation.
static USER_LABELS: StaticCell<UserLabels<1, 4>> = StaticCell::new();
// Binding registry. Capacity 16 — `TestBinding` writes a 17-entry
// table and expects `RESOURCE_EXHAUSTED`, so this bound is what makes
// that step pass. Two fabrics × ~8 entries per fabric is comfortably
// above what the YAML's per-fabric scenarios actually exercise.
static BINDINGS: StaticCell<Bindings<16>> = StaticCell::new();
// OTA Provider role (gated behind `--filepath`): the file-backed image source
// and a small pool of BDX block-staging buffers.
static OTA_IMAGES: StaticCell<OtaFileImages> = StaticCell::new();
static BDX_BUFFERS: StaticCell<MatterBuffers<2>> = StaticCell::new();

// Diagnostic Logs role (driven by `--end_user_support_log` / `--network_diagnostics_log`
// / `--crash_log`): the file-backed log source, plus a small pool of BDX staging
// buffers (one for an inline read, one for a concurrent BDX transfer).
static LOG_PROVIDER: StaticCell<LogFileProvider> = StaticCell::new();
static DLOG_BUFFERS: StaticCell<MatterBuffers<2>> = StaticCell::new();

static SW_FAULT_NOTIFY: Notification<CriticalSectionRawMutex> = Notification::new();

fn main() -> Result<(), Error> {
    // Logs go to stdout at debug level, which is what the ConnectedHomeIP
    // harness reads: it waits for a ready pattern in this stream, and a
    // failing run is diagnosed by reading it beside chip-tool's own log.
    logging::init();

    // Optional `--discriminator <u16>` / `--passcode <u32>` overrides for the
    // hardcoded `TEST_DEV_COMM` defaults. Used by tests like TC-SC-7.1 that
    // assert the device is *not* using the spec-default `3840`/`20202021`.
    let comm_data = args::comm_overrides();
    let passcode = u32::from_le_bytes(*comm_data.password.access());
    // Optional `--port <u16>` override for the default Matter UDP/TCP port.
    // Used by tests that spawn a *second* CHIP Matter app under the test
    // framework's control (e.g. TC-SC-3.5, where `chip-all-clusters-app`
    // takes the default 5540 as TH_SERVER and the rs-matter DUT must move
    // out of the way).
    let port = args::port_override();
    info!(
        "Commissioning data: discriminator={}, passcode={}, port={}",
        comm_data.discriminator, passcode, port,
    );

    let matter = MATTER.uninit().init_with(Matter::init(
        &BASIC_INFO,
        comm_data.into(),
        &TEST_DEV_ATT,
        port,
    ));

    // Persistence
    let store = args::file_kv_store();

    // Create the transport buffers
    let buffers = BUFFERS.uninit().init_with(MatterBuffers::init());

    // Create the data model state (subscriptions, events).
    // Persistent subscriptions are compiled in via the `persistent-subscriptions`
    // feature, so a subscriber keeps its subscription across a reboot.
    let state: InteractionModelState = InteractionModelState::new();

    // Bind the KV access object (the KV scratch buffer lives in `Matter`).
    let kv = matter.kv(store);

    // Re-hydrate the `Matter` instance (fabrics, basic info, RTC).
    matter.startup(&kv)?;

    // Persist the reboot count this boot established. A real product would
    // defer this until the boot looks healthy, so a boot loop never writes;
    // a test binary that is about to be driven by the harness has no such
    // concern.
    matter.persist_reboot_count(&kv)?;

    // Create the crypto instance
    let crypto = default_crypto(rand::rng(), DAC_PRIVKEY);

    let mut rand = crypto.rand()?;

    // Our on-off cluster
    let on_off_handler_1 = OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        1,
        rs_matter::persist::VENDOR_KEYS_START + 0x10,
        TestOnOffDeviceLogic::new(false),
    );

    // On-off cluster for 2nd endpoint
    let on_off_handler_2 = OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        2,
        rs_matter::persist::VENDOR_KEYS_START + 0x11,
        TestOnOffDeviceLogic::new(false),
    );

    // Scenes Management for both light endpoints. Each takes the endpoint's
    // own On/Off handler as its single scene-aware cluster, so a stored scene
    // captures and recalls that endpoint's OnOff state.
    let scenes_state_1 = SCENES_STATE_1.uninit().init_with(ScenesState::init());
    let scenes_state_2 = SCENES_STATE_2.uninit().init_with(ScenesState::init());

    let scenes_handler_1 = ScenesHandler::new(
        Dataver::new_rand(&mut rand),
        matter,
        scenes_state_1,
        (&on_off_handler_1, ()),
    );
    let scenes_handler_2 = ScenesHandler::new(
        Dataver::new_rand(&mut rand),
        matter,
        scenes_state_2,
        (&on_off_handler_2, ()),
    );

    // Shared UserLabel registry. We only host the UserLabel cluster on
    // the root endpoint here, so `E = 1` is enough (raise it if more
    // endpoints later acquire the cluster). Re-hydrated from KV by the
    // `Startup` lifecycle op delivered to the data model below.
    let user_labels = USER_LABELS.uninit().init_with(UserLabels::init());

    let user_label_handler =
        UserLabelHandler::new(Dataver::new_rand(&mut rand), ROOT_ENDPOINT_ID, user_labels);

    // Binding registry — same `StaticCell` + in-place-init pattern as
    // UserLabels. Re-hydrated from KV by the `Startup` lifecycle op so
    // bindings written pre-reboot survive.
    let bindings = BINDINGS.uninit().init_with(Bindings::init());

    let binding_handler_ep0 =
        BindingHandler::new(Dataver::new_rand(&mut rand), ROOT_ENDPOINT_ID, bindings);

    // TimeZone / DSTOffset storage for the TimeSync cluster's `TIME_ZONE`
    // feature. Both lists are `nonVolatile` quality; the TimeSync handler
    // re-hydrates them from `im.startup()`, like the labels and bindings above.
    static TIME_ZONE_STORE: StaticCell<TimeZoneStore> = StaticCell::new();
    let time_zone_store: &TimeZoneStore = TIME_ZONE_STORE.init(TimeZoneStore::new());

    let time_sync_handler =
        TimeSyncHandler::new_with_time_zone(Dataver::new_rand(&mut rand), matter, time_zone_store);
    let binding_handler_ep1 = BindingHandler::new(Dataver::new_rand(&mut rand), 1, bindings);

    // Identify handlers for EP1/EP2 — owned by `main` (rather than moved
    // into the handler chain) because the per-endpoint Groups handlers
    // borrow them for `AddGroupIfIdentifying`.
    let identify_handler_ep1 = IdentifyHandler::new(Dataver::new_rand(&mut rand));
    let identify_handler_ep2 = IdentifyHandler::new(Dataver::new_rand(&mut rand));

    // Our unit testing cluster data
    let unit_testing_data = UNIT_TESTING_DATA
        .uninit()
        .init_with(Mutex::init(UnitTestingHandlerData::init()));

    // `--app-pipe <path>` is only ever supplied by `TC_BINFO_3_2`. We use it
    // as the trigger to switch the device's BasicInformation cluster metadata
    // to the variant that exposes the provisional `ConfigurationVersion`
    // attribute, while leaving the default system_tests build (used by
    // `TestBasicInformation` and everything else) on the upstream-1.5
    // attribute set.
    // OTA role inputs: the `OTA_SuccessfulTransfer` integration test starts the
    // provider with `--filepath <ota image>` and the requestor with
    // `--otaDownloadPath <dst>`. The OTA clusters are always present in `NODE`
    // now, so these only configure behavior (the image to serve / where to write
    // the download); they don't change the device composition.
    let ota_filepath = args::parse_arg_opt_override("--filepath", |s| s.to_string());
    let ota_download_path = args::parse_arg_opt_override("--otaDownloadPath", |s| s.to_string());
    let ota_images: &OtaFileImages = OTA_IMAGES.init(OtaFileImages::new(ota_filepath));
    let ota_providers = Providers::new();
    let ota_state = OtaState::new(ROOT_ENDPOINT_ID);

    // Diagnostic Logs role inputs: `TestDiagnosticLogs` (re)starts the DUT with a
    // log-file path per intent. Always wired (the cluster is always present); when
    // a path is absent or the file is missing, that intent reports `NoLogs`.
    let log_provider: &LogFileProvider = LOG_PROVIDER.init(LogFileProvider::new(
        args::parse_arg_opt_override("--end_user_support_log", |s| s.to_string()),
        args::parse_arg_opt_override("--network_diagnostics_log", |s| s.to_string()),
        args::parse_arg_opt_override("--crash_log", |s| s.to_string()),
    ));
    let dlog_buffers: &MatterBuffers<2> = DLOG_BUFFERS.uninit().init_with(MatterBuffers::init());

    let app_pipe = parse_app_pipe_override();

    // `--groupcast` (mirroring upstream's dedicated groupcast app variants)
    // selects the Groupcast-enabled composition - see `NODE_GROUPCAST`.
    let groupcast = std::env::args().any(|arg| arg == "--groupcast");

    let node: &'static Node<'static> = if groupcast {
        &NODE_GROUPCAST
    } else if app_pipe.is_some() {
        &NODE_BINFO_PROVISIONAL
    } else {
        &NODE
    };

    #[cfg(feature = "test-tcp")]
    matter.transport().set_tcp_capability(
        rs_matter::transport::network::tcp::TcpCapability::ServerOnly(
            rs_matter::transport::MAX_RX_BUF_SIZE as u32,
        ),
    );

    // Dump the data model as JSON for `cargo xtask pics`, then exit.
    if args::dump_pics_json(matter, node)? {
        return Ok(());
    }

    // Optional `--enable-key <hex32>` plumbing for `TC_TestEventTrigger`.
    // When present, the device flips `GeneralDiagnostics::TestEventTriggersEnabled`
    // to true and validates the `TestEventTrigger` invoke key against the
    // supplied bytes. Without it, the default `()` `GenDiag` impl reports
    // disabled and rejects every trigger.
    // Shared ICD state for the ICD Management cluster. The ICD Management
    // handler re-hydrates the registrations and the Check-In counter from
    // `im.startup()` (and seeds the advertised operating mode from them), so
    // both survive a reboot. Only the persistence epoch is ours to pick: the
    // counter's starting value is the stored boundary, or a random one on a
    // first boot.
    let icd: &'static LitIcd = ICD.uninit().init_with(LitIcd::init(
        ICD_COUNTER_EPOCH,
        ICD_MODE,
        ICD_SIT_SLOW_POLL_MS,
    ));

    let gen_diag: &'static dyn GenDiag = if let Some(key) = parse_enable_key_override() {
        info!("TestEventTrigger enabled with configured 16-byte key");
        GEN_DIAG.init(TestEventTriggerDiag {
            enable_key: key,
            icd,
        })
    } else {
        &()
    };

    // Create the Data Model instance
    let im = InteractionModel::new(
        matter,
        &crypto,
        buffers,
        data_model(
            matter,
            node,
            gen_diag,
            rand,
            unit_testing_data,
            &on_off_handler_1,
            &on_off_handler_2,
            scenes_handler_1,
            scenes_handler_2,
            &user_label_handler,
            &binding_handler_ep0,
            &binding_handler_ep1,
            &identify_handler_ep1,
            &identify_handler_ep2,
            ota_images,
            &ota_providers,
            &ota_state,
            dlog_buffers,
            log_provider,
            icd,
            &time_sync_handler,
        ),
        &kv,
        &state,
    );

    // Bring the Data Model to its operational state - before the responder
    // starts accepting commissioner traffic. This re-hydrates the IM state
    // (events epoch), replays any persisted subscriptions into
    // the reporter's table (so a subscriber that had a subscription before this
    // reboot keeps receiving reports instead of having to notice the loss and
    // re-subscribe), and delivers the `Startup` lifecycle op to all cluster
    // handlers - so e.g. the post-reboot `Verify User Label List after reboot`
    // step of the `TestUserLabelCluster` YAML test sees the labels the previous
    // boot wrote.
    futures_lite::future::block_on(im.startup())?;

    // Responder = the default IM + Secure Channel handler chain, plus a BDX
    // protocol handler for the OTA Provider role. BDX is inert without OTA
    // traffic, so this is equivalent to `DefaultResponder` for every non-OTA
    // test. We can't use `DefaultResponder` directly because it builds its
    // handler chain internally with no way to inject BDX.
    let bdx_buffers: &MatterBuffers<2> = BDX_BUFFERS.uninit().init_with(MatterBuffers::init());
    let main_handler = ChainedExchangeHandler::new(
        PROTO_ID_INTERACTION_MODEL,
        &im,
        SecureChannel::new(im.matter(), im.crypto(), &im),
    )
    .chain(
        PROTO_ID_BDX,
        Bdx::new(OtaBdxHandler::new(bdx_buffers, ota_images)),
    );
    let main_responder = Responder::new("Responder", main_handler, matter, 0);
    // Busy responder (matches `DefaultResponder`'s 500ms busy pool) so a flood of
    // exchanges gets "try again later" rather than being dropped. 16 / 4 chosen to
    // match `max-sessions-32`: TC_SC_3_6 establishes 15 subscriptions back-to-back
    // and the initial-report exchanges overlap with the next handshake, overflowing
    // a smaller pool with IM BUSY (status 0x9c).
    let busy_responder = Responder::new_busy(matter, 500);

    let mut respond = pin!(async {
        let mut actual = pin!(main_responder.run::<16>());
        let mut busy = pin!(busy_responder.run::<4>());

        Ok(select(&mut actual, &mut busy).coalesce().await?)
    });

    // Run the background job of the data model
    let mut im_job = pin!(async { Ok(im.run().await?) });

    // Bind the UDP socket. When `--port` is overridden we have to bind to
    // the same port instead of the default `MATTER_SOCKET_BIND_ADDR` (which
    // is hard-coded to 5540).
    let bind_addr = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::UNSPECIFIED,
        port,
        0,
        0,
    ));
    let udp_socket = async_io::Async::<UdpSocket>::bind(bind_addr)?;

    #[allow(unused_mut)]
    let (mut net_send, mut net_recv, mut net_multicast) = (&udp_socket, &udp_socket, &udp_socket);

    // Optionally bind a TCP listener as well
    #[cfg(feature = "test-tcp")]
    let tcp = {
        use rs_matter::transport::network::tcp::{TcpConfig, TcpNetwork, TcpNetworkBuffers};

        let tcp_socket = async_io::Async::<std::net::TcpListener>::bind(bind_addr)?;
        let tcp_buffers = TCP_BUFFERS.uninit().init_with(TcpNetworkBuffers::init());

        info!("TCP transport enabled, listening on {}", bind_addr);

        TcpNetwork::new(tcp_socket, tcp_buffers, &TcpConfig::new())?
    };

    // Optionally create a chained UDP+TCP network
    #[cfg(feature = "test-tcp")]
    let (mut net_send, mut net_recv, mut net_multicast) = {
        use rs_matter::transport::network::{Address, ChainedNetwork};

        let net_send = ChainedNetwork::new(|addr: &Address| addr.is_tcp(), &tcp, net_send);
        let net_recv = ChainedNetwork::new(|addr: &Address| addr.is_tcp(), &tcp, net_recv);

        (net_send, net_recv, net_multicast)
    };

    // Run the Matter and mDNS transports
    let mut mdns = pin!(mdns::run_mdns(matter, &crypto));
    #[cfg(feature = "test-tcp")]
    let mut transport = pin!(select(
        async {
            Ok(matter
                .run(&crypto, &mut net_send, &mut net_recv, &mut net_multicast)
                .await?)
        },
        async { Ok(tcp.run().await?) },
    )
    .coalesce());
    #[cfg(not(feature = "test-tcp"))]
    let mut transport = pin!(async {
        Ok(matter
            .run(&crypto, &mut net_send, &mut net_recv, &mut net_multicast)
            .await?)
    });

    // We need to always print the QR text, because the test runner expects it to be printed
    // even if the device is already commissioned
    matter.print_standard_qr_text(DiscoveryCapabilities::IP)?;

    if !matter.has_fabrics() {
        // If the device is not commissioned yet, print the QR code to the console
        // and enable basic commissioning

        matter.print_standard_qr_code(QrTextType::Unicode, DiscoveryCapabilities::IP)?;

        matter.open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, &crypto, &())?;
    }

    // Optional `--app-pipe <path>` CLI integration.
    //
    // The CHIP Python test framework (`MatterBaseTest::write_to_app_pipe`) sends out-of-band JSON
    // commands to the DUT through a named pipe at the given path.
    let mut app_pipe_actions = pin!(run_app_pipe_actions(app_pipe, |action| {
        if action.contains("SimulateConfigurationVersionChange") {
            im.bump_configuration_version()?;

            Ok(true)
        } else {
            Ok(false)
        }
    }));

    // Listen to SIGTERM (or Ctrl-C on Windows, where SIGTERM is not
    // supported by `async-signal`) because at the end of the test we'll
    // receive it.
    #[cfg(not(windows))]
    let mut term_signal = Signals::new([Signal::Term])?;
    #[cfg(windows)]
    let mut term_signal = Signals::new([Signal::Int])?;
    let mut term = pin!(async {
        term_signal.next().await;
        Ok(())
    });

    let mut sw_fault_emitter = pin!(emit_software_fault_on_trigger(&im));

    // Persists the ICD Check-In counter after a counter-invalidation trigger
    // moves the boundary (`TC_ICDManagementCluster`).
    let mut icd_counter_persist = pin!(persist_icd_counter_on_trigger(icd, &kv));

    // OTA Requestor role loop (active only with `--otaDownloadPath`): reacts to
    // `AnnounceOTAProvider` by downloading the image from the announced provider.
    let mut ota_job = pin!(run_ota_requestor(
        matter,
        &crypto,
        &ota_providers,
        &ota_state,
        &im,
        ota_download_path,
    ));

    // Combine all async tasks in a single one
    let all = select4(
        &mut transport,
        &mut mdns,
        &mut app_pipe_actions,
        select4(
            &mut respond,
            &mut im_job,
            select(&mut sw_fault_emitter, &mut icd_counter_persist).coalesce(),
            select(&mut term, &mut ota_job).coalesce(),
        )
        .coalesce(),
    );

    // Run with a simple `block_on`. Any local executor would do.
    futures_lite::future::block_on(all.coalesce())
}

/// Overriden so that:
/// - We can set the product appearance to what the `TestBasicInformation` tests expect;
/// - We can set the device type and pairing hint to what the `TestDiscovery` tests expect.
/// - When the `test-tcp` feature is enabled, we advertise TCP support via mDNS (`T=1`).
/// - We advertise `MaxPathsPerInvoke = 1`. This is the spec minimum and keeps
///   `TC_IDM_1_4` on the short path (it skips steps 3+ for devices that report 1),
///   avoiding test-only requirements like `TestEventTriggers` on the General Diagnostics
///   cluster which we do not implement.
const BASIC_INFO: BasicInfoConfig<'static> = BasicInfoConfig {
    product_appearance: ProductAppearance {
        finish: ProductFinish::Satin,
        color: Some(ProductColor::Purple),
    },
    device_type: Some(0x0101),
    pairing_hint: PairingHintFlags::PRESS_RESET_BUTTON,
    max_paths_per_invoke: 1,
    // Session Idle/Active Intervals (ms). Advertised as the SII/SAI DNS-SD keys;
    // an ICD must publish them so discovery knows its polling cadence.
    sii: Some(500),
    sai: Some(300),
    // Factory-default `DeviceLocation`. Only served when the
    // `NODE_BINFO_PROVISIONAL` variant advertises the attribute (inert
    // otherwise); a non-null factory value is what `TC_BINFO_2_1` step 24
    // requires from the pre-write read.
    device_location: Some(DeviceLocationConfig {
        location_name: "rs-matter test rig",
        floor_number: Some(1),
        area_type: None,
    }),
    ..TEST_DEV_DET
};

/// The Node meta-data describing our Matter device.
///
/// EP0 uses `clusters!(eth;)` for the Root Node system cluster set
/// (Matter Core spec / Device Library: Root Node device
/// type 0x0016 does not list Groups). Groups is then *manually
/// re-added* at EP0 because the YAML test `TestGroupMessaging`
/// exercises group-addressed writes against root-endpoint attributes
/// like `BasicInformation::NodeLabel`, which require the device's
/// Root Node endpoint to be a member of a multicast group — and the
/// only way to achieve that is per-endpoint Groups membership (App
/// Cluster spec). The matching runtime handler binding for
/// Groups at `ROOT_ENDPOINT_ID` is wired in `with_eth_sys` below; the
/// library-level `with_*_sys` chain no longer adds it.
///
/// Spec note: Matter Core Spec says extra clusters MAY be present
/// on an endpoint and clients MAY ignore them — i.e. having Groups on
/// EP0 is permitted but does mean a strict device-type-conformance
/// run (`TC_DeviceConformance::test_TC_IDM_10_5`) would flag it as an
/// "extra cluster". That test is not on `system_tests`'s active
/// run list (see the `TC_DeviceConformance` skip comment in
/// `xtask/src/itest.rs`). The library-level `g*` macro variants and
/// the Groups matcher in `with_sys()` were dropped to keep
/// device-type-pure compositions the *default* — having Groups on
/// EP0 here is a deliberate per-fixture exception.
///
/// `UserLabel` (cluster ID 0x0041) is also wired onto EP0 even though
/// it isn't part of the Root Node device type — the
/// `TestUserLabelClusterConstraints` YAML test targets `endpoint: 0`
/// and exercises the `LabelList` length-constraint behaviour. Same
/// rationale as Groups: Matter Core Spec permits extras, our
/// device-type-conformance test is already on the skip list.
/// Static fixed-label data exposed by EP1's `FixedLabel` cluster.
/// `TC_FLABEL_2_1` step 2 asserts every entry's `label`/`value` is a
/// string ≤ 16 bytes (Matter Application Cluster Spec); both
/// pairs below satisfy that constraint.
const FIXED_LABELS_EP1: &[FixedLabelEntry<'static>] = &[
    FixedLabelEntry {
        label: "room",
        value: "test",
    },
    FixedLabelEntry {
        label: "orientation",
        value: "north",
    },
];

/// The "Common Number" standard semantic tag namespace (Matter Standard
/// Namespaces spec, chapter 8).
const NS_COMMON_NUMBER: u8 = 0x07;

/// Semantic tags distinguishing endpoint 1 from endpoint 2.
///
/// Both endpoints carry the same device type (`DEV_TYPE_ON_OFF_LIGHT`) under
/// the same parent, which Matter Core spec 9.5 only permits when each reports a
/// non-empty and mutually distinct `Descriptor::TagList`. `TC_DESC_2_2` checks
/// exactly that. "One"/"Two" from the Common Number namespace is the least
/// presumptuous way to tell two otherwise-identical lights apart - a positional
/// namespace would assert a physical arrangement this fixture does not have.
const TAGS_EP1: &[SemanticTag<'static>] = &[SemanticTag::new(NS_COMMON_NUMBER, 0x01)];
const TAGS_EP2: &[SemanticTag<'static>] = &[SemanticTag::new(NS_COMMON_NUMBER, 0x02)];

/// Manufacturer-assigned unique IDs for endpoints 1 and 2, served via
/// `Descriptor::EndpointUniqueID` (see [`Endpoint::with_unique_id`]).
/// `TC_DeviceBasicComposition` cross-checks node-wide uniqueness when the
/// attribute is present.
const UNIQUE_ID_EP1: &str = "rs-matter-test-ep1";
const UNIQUE_ID_EP2: &str = "rs-matter-test-ep2";

/// `Descriptor` metadata for endpoints 1 and 2: [`desc::CLUSTER_TAG_LIST`]
/// (both endpoints carry semantic tags) plus the optional `EndpointUniqueID`
/// attribute (both carry a unique ID).
const DESC_CLUSTER_TAGS_AND_UNIQUE_ID: Cluster<'static> =
    desc::CLUSTER_TAG_LIST.with_attrs(rs_matter::with!(
        required;
        desc::AttributeId::TagList | desc::AttributeId::EndpointUniqueID
    ));

/// The device types of EP0: Root Node + the OTA roles + Power Source.
///
/// EP0 hosts the OTA Provider (0x0029) and Requestor (0x002A) clusters for
/// the `OTA_*` itests. Declaring the matching device types alongside the
/// Root Node makes them part of this endpoint's composition rather than
/// "extra" clusters, which `TC_IDM_10_5` (device-type conformance) rejects.
/// `DEV_TYPE_POWER_SOURCE` is declared alongside Root Node per Device
/// Library 2.1.4 for the same reason.
const EP0_DEVICE_TYPES: &[DeviceType] = devices!(
    DEV_TYPE_ROOT_NODE,
    DEV_TYPE_OTA_REQUESTOR,
    DEV_TYPE_OTA_PROVIDER,
    DEV_TYPE_POWER_SOURCE
);

/// The EP0 cluster set of the default [`NODE`]:
/// - `SoftwareDiagnostics` declares `SoftwareFault`, which the test event
///   trigger emits (`TC_DGSW_2_2`);
/// - `TimeSynchronization` claims `TIME_SYNC_CLIENT` so the device advertises
///   `TrustedTimeSource` + `SetTrustedTimeSource` — exercised by
///   `TC_TIMESYNC_2_13`, consumed by [`time_sync::client::TimeSyncClient`];
/// - `Groups` is re-added because `TestGroupMessaging` exercises
///   group-addressed writes against root-endpoint attributes;
/// - OTA Provider/Requestor are always present, inert unless the OTA harness
///   passes `--filepath` / `--otaDownloadPath`;
/// - Diagnostic Logs serves logs only when started with the log-file flags;
/// - ICD Management (Check-In Protocol only) for the `TC_ICDM_*` itests;
/// - PowerSource (featureless/wired) for `TC_PS_2_3` and
///   `is_battery_powered()`-style probes.
const EP0_CLUSTERS: &[Cluster<'static>] = clusters!(
    eth,
    sw_diag(software_fault),
    time_sync(time_zone, time_sync_client);
    groups::GroupsHandler::CLUSTER,
    user_label::CLUSTER,
    binding::CLUSTER,
    OTA_PROVIDER_CLUSTER,
    OTA_REQUESTOR_CLUSTER,
    DIAGNOSTIC_LOGS_CLUSTER,
    ICD_MGMT_CLUSTER,
    power_source::CLUSTER
);

/// The EP0 cluster set of [`NODE_GROUPCAST`] (selected via the `--groupcast`
/// flag, mirroring upstream's dedicated groupcast-enabled app variants):
/// [`EP0_CLUSTERS`] plus
/// - the Groupcast cluster (0x0065, provisional) with all three features
///   (Listener + Sender + PerGroup), for the `TC_GC_*` itests;
/// - `acl(aux)`: the Access Control cluster advertises the provisional
///   `AUXILIARY` feature + `AuxiliaryACL` attribute, which the Groupcast
///   cluster synthesizes entries into (`TC_GC_2_2/2_4/2_5` read them;
///   `TC_ACE_1_6` relies on the access they grant).
///
/// This is deliberately NOT the default composition: with `AUXILIARY`
/// advertised, wildcard-target Group-auth ACL entries no longer cover the
/// root endpoint (Matter Core spec), which would break `TestGroupMessaging`'s
/// legacy group-addressed writes to EP0 attributes - upstream likewise runs
/// that suite against a non-groupcast app.
const EP0_CLUSTERS_GROUPCAST: &[Cluster<'static>] = clusters!(
    eth,
    acl(aux),
    sw_diag(software_fault),
    time_sync(time_zone, time_sync_client);
    groups::GroupsHandler::CLUSTER,
    groupcast::GroupcastHandler::CLUSTER,
    user_label::CLUSTER,
    binding::CLUSTER,
    OTA_PROVIDER_CLUSTER,
    OTA_REQUESTOR_CLUSTER,
    DIAGNOSTIC_LOGS_CLUSTER,
    ICD_MGMT_CLUSTER,
    power_source::CLUSTER
);

/// Build the EP0 endpoint for the given cluster set.
///
/// `Binding` (cluster ID 0x001E) is wired on EP0 too because `TestBinding`
/// exercises writes against both endpoints and asserts per-endpoint
/// isolation. Pairing Binding-server with a client cluster declaration in
/// `client_clusters` is the rs-matter way to advertise "this endpoint will
/// initiate `OnOff` interactions" via `Descriptor::ClientList`.
const fn ep0(clusters: &'static [Cluster<'static>]) -> Endpoint<'static> {
    Endpoint::new_with_clients(
        ROOT_ENDPOINT_ID,
        EP0_DEVICE_TYPES,
        clusters,
        &[on_off::FULL_CLUSTER.id],
    )
}

const NODE: Node<'static> = Node {
    endpoints: &[ep0(EP0_CLUSTERS), EP1, EP2],
};

/// Like [`NODE`], but with the Groupcast cluster (and the aux-ACL-enabled
/// Access Control metadata) on EP0 - see [`EP0_CLUSTERS_GROUPCAST`].
/// Selected via the `--groupcast` flag, which only the `TC_GC_*` (and,
/// later, `TC_ACE_1_6`) itests pass.
const NODE_GROUPCAST: Node<'static> = Node {
    endpoints: &[ep0(EP0_CLUSTERS_GROUPCAST), EP1, EP2],
};

/// The wash cycles.
///
/// Constrained by `Test_TC_LWM_2_1`'s PIXITs: it changes to mode `2`
/// (`PIXIT.LWM.MODE_CHANGE_OK`) and expects mode `5` to be *absent* so the
/// `UnsupportedMode` step has an invalid value to send. Ids are otherwise
/// non-contiguous on purpose - `Mode` is an identifier, not an index.
///
/// At least one mode must carry the `Normal` tag, which both the Laundry
/// Washer Mode spec and `TC_LWM_1_2` require.
const WASH_CYCLES: &[Mode<laundry_washer_mode::ModeTag>] = &[
    Mode::new(
        0,
        "Normal",
        &[ModeTag::Standard(laundry_washer_mode::ModeTag::Normal)],
    ),
    Mode::new(
        2,
        "Delicate",
        &[
            ModeTag::Standard(laundry_washer_mode::ModeTag::Delicate),
            ModeTag::Standard(laundry_washer_mode::ModeTag::LowNoise),
        ],
    ),
    Mode::new(
        3,
        "Heavy",
        &[ModeTag::Standard(laundry_washer_mode::ModeTag::Heavy)],
    ),
    Mode::new(
        4,
        "Whites",
        &[ModeTag::Standard(laundry_washer_mode::ModeTag::Whites)],
    ),
];

/// A Mode Base *derived* cluster on EP1: Laundry Washer Mode.
///
/// Present so the generic Mode Base handler
/// ([`rs_matter::dm::clusters::mode::ModeHandler`]) is exercised by CHIP's own
/// conformance harness - `TC_LWM_1_2` runs the shared `ModeBaseClusterChecks`
/// (mode/label uniqueness, tag ranges, at least one standard tag per mode,
/// `CurrentMode` within `SupportedModes`), and `Test_TC_LWM_2_1` drives
/// `ChangeToMode` including the `UnsupportedMode` path.
///
/// Laundry Washer Mode is an arbitrary pick among the ten derived clusters:
/// they share one handler, so covering one covers the shared logic. It carries
/// no `StatusCode` enum of its own, so `change_to_mode` here never refuses -
/// `LWM.S.M.CAN_TEST_MODE_FAILURE=0` in the `.pics` says as much, and the
/// failure step is skipped accordingly.
struct LaundryWasherModeLogic {
    current: Cell<ModeId>,
}

impl LaundryWasherModeLogic {
    const fn new() -> Self {
        Self {
            current: Cell::new(0),
        }
    }
}

impl ModeHooks for LaundryWasherModeLogic {
    const CLUSTER: Cluster<'static> = laundry_washer_mode::CLUSTER;

    type ModeTag = laundry_washer_mode::ModeTag;

    fn supported_modes(&self) -> &[Mode<'_, Self::ModeTag>] {
        WASH_CYCLES
    }

    fn change_to_mode(&self, mode: ModeId) -> Result<(), ModeChangeError> {
        trace!("LaundryWasherModeLogic: wash cycle -> {mode}");
        self.current.set(mode);

        Ok(())
    }
}

/// EP1 of all node variants.
///
/// `FixedLabel` (cluster ID 0x0040) is wired on EP1 because `TC_FLABEL_2_1`
/// runs with `--endpoint 1` and skips cleanly via
/// `has_attribute(FixedLabel.LabelList)` when the cluster is absent; adding
/// it here turns the skip into an actual content + read-only-write check.
///
/// `Binding` is wired on EP1 to satisfy `TestBinding`, which writes/reads its
/// primary table here. Paired with a client-cluster declaration so
/// `Descriptor::ClientList` truthfully advertises the intent to control OnOff
/// bulbs.
const EP1: Endpoint<'static> = Endpoint::new_with_clients(
    1,
    devices!(DEV_TYPE_ON_OFF_LIGHT, DEV_TYPE_POWER_SOURCE),
    clusters!(
        DESC_CLUSTER_TAGS_AND_UNIQUE_ID,
        identify::CLUSTER,
        groups::GroupsHandler::CLUSTER,
        fixed_label::CLUSTER,
        binding::CLUSTER,
        TestOnOffDeviceLogic::CLUSTER,
        // Mandatory for the On/Off Light device type
        SCENES_FULL_CLUSTER,
        UnitTestingHandler::CLUSTER,
        // Second PowerSource instance (see `POWER_SOURCE_EP1`).
        power_source::CLUSTER,
        // A Mode Base derived cluster, as an extra cluster on this endpoint.
        LaundryWasherModeLogic::CLUSTER
    ),
    &[on_off::FULL_CLUSTER.id],
)
.with_tags(TAGS_EP1)
.with_unique_id(UNIQUE_ID_EP1);

/// EP2 of all node variants.
const EP2: Endpoint<'static> = Endpoint::new(
    2,
    devices!(DEV_TYPE_ON_OFF_LIGHT),
    clusters!(
        DESC_CLUSTER_TAGS_AND_UNIQUE_ID,
        identify::CLUSTER,
        groups::GroupsHandler::CLUSTER,
        TestOnOffDeviceLogic::CLUSTER,
        // Mandatory for the On/Off Light device type
        SCENES_FULL_CLUSTER
    ),
)
.with_tags(TAGS_EP2)
.with_unique_id(UNIQUE_ID_EP2);

/// The OTA Software Update Provider cluster metadata, exactly as served by
/// [`OtaProviderHandler`] (so `NODE`'s declaration matches the handler).
const OTA_PROVIDER_CLUSTER: Cluster<'static> =
    <OtaProviderHandler<&OtaFileImages> as ClusterAsyncHandler>::CLUSTER;

/// The OTA Software Update Requestor cluster metadata, as served by
/// [`OtaRequestorHandler`].
const OTA_REQUESTOR_CLUSTER: Cluster<'static> = OtaRequestorHandler::CLUSTER;

/// The Diagnostic Logs cluster metadata, exactly as served by the
/// [`DiagLogsHandler`] wired in `data_model` (so `NODE`'s declaration
/// matches the handler).
const DIAGNOSTIC_LOGS_CLUSTER: Cluster<'static> = <DiagLogsHandler<
    &MatterBuffers<2>,
    &LogFileProvider,
> as diag_logs::ClusterAsyncHandler>::CLUSTER;

/// The ICD Management cluster metadata, as served by [`LitIcdMgmtHandler`]
/// (so `NODE`'s declaration matches the handler). The Dynamic SIT/LIT variant:
/// the `TestIcdManagementCluster` YAML expects the reference LIT-ICD fixture's
/// `FeatureMap` of `0x0F`.
const ICD_MGMT_CLUSTER: Cluster<'static> = LitIcdMgmtHandler::CLUSTER_DSLS;

/// Mode config the test ICD advertises. Spec-valid for a LIT-capable device
/// (idle within `[1, 64800]` s, `idle*1000 >= active`, `threshold >= 5000`), and
/// matched to the reference LIT-ICD fixture the `TestIcdManagementCluster` YAML
/// expects. The trigger hint sets a single instruction-dependent bit
/// (`CustomInstruction`), so a non-empty instruction accompanies it.
const ICD_MODE: IcdModeConfig = IcdModeConfig {
    idle_mode_duration_s: 3600,
    active_mode_duration_ms: 10000,
    active_mode_threshold_ms: 5000,
    user_active_mode_trigger_hint: 0x111D,
    user_active_mode_trigger_instruction: "Press the button to wake the device",
};

/// The slow poll while the test ICD operates as a SIT. The test harness runs on
/// a LAN, so the device might as well be quick to reach before it is
/// registered; the value is otherwise arbitrary.
const ICD_SIT_SLOW_POLL_MS: u32 = 5000;

/// The Check-In counter epoch — how far ahead each persisted boundary jumps, so
/// the counter survives reboots without a flash write per message.
const ICD_COUNTER_EPOCH: u32 = 100;

/// Download protocols this requestor advertises (BDX only).
const OTA_PROTOCOLS: &[DownloadProtocolEnum] = &[DownloadProtocolEnum::BDXSynchronous];

/// Alternate Node metadata used when the test framework signals it intends
/// to run a test needing the provisional `BasicInformation::DeviceLocation`
/// attribute exposed (via `--app-pipe` - `TC_BINFO_3_2` and `TC_BINFO_2_1`).
/// It's identical to `NODE` except that endpoint 0's cluster list substitutes
/// `basic_info::CLUSTER_DEVICE_LOCATION` for the standard
/// `BasicInfoHandler::CLUSTER`, putting `DeviceLocation` in `AttributeList`
/// and accepting reads/writes on it. The runtime handler chain
/// (`with_eth_sys`) is unchanged: the standard `BasicInfoHandler` always
/// implements `device_location()`/`set_device_location()` against
/// `BasicInfoSettings`, so access dispatches to it once the metadata allows
/// the attribute through.
///
/// We can't condition this at the rs-matter library level because `Cluster`'s
/// `WithAttrs` filter is a plain `fn`-pointer with no access to runtime
/// state, so we keep the choice in the test app and pick at startup. Other
/// system_tests-driven YAML/Python tests (notably `TestBasicInformation`,
/// which pins `BasicInformation::AttributeList` to an exact set that excludes
/// the provisional `DeviceLocation`) keep using the default `NODE`.
const NODE_BINFO_PROVISIONAL: Node<'static> = Node {
    endpoints: &[
        // Manually expanded `clusters!(eth;)` with `BasicInfoHandler::CLUSTER`
        // replaced by `BASIC_INFO_CLUSTER_DEVICE_LOCATION`. Keep this in sync
        // with `clusters!(eth;)` in `rs-matter/src/dm/types/cluster.rs`.
        // `GroupsHandler::CLUSTER` and `user_label::CLUSTER` are
        // included for the same `TestGroupMessaging` /
        // `TestUserLabelClusterConstraints` reasons documented on `NODE`.
        Endpoint::new_with_clients(
            ROOT_ENDPOINT_ID,
            // EP0 hosts the OTA Provider (0x0029) and Requestor (0x002A) clusters for
            // the `OTA_*` itests. Declaring the matching device types alongside the
            // Root Node makes them part of this endpoint's composition rather than
            // "extra" clusters, which `TC_IDM_10_5` (device-type conformance) rejects.
            devices!(
                DEV_TYPE_ROOT_NODE,
                DEV_TYPE_OTA_REQUESTOR,
                DEV_TYPE_OTA_PROVIDER
            ),
            clusters!(
                desc::DescHandler::CLUSTER,
                acl::AclHandler::CLUSTER,
                BASIC_INFO_CLUSTER_DEVICE_LOCATION,
                gen_comm::GenCommHandler::CLUSTER,
                gen_diag::GenDiagHandler::CLUSTER,
                adm_comm::AdminCommHandler::CLUSTER,
                noc::NocHandler::CLUSTER,
                grp_key_mgmt::GrpKeyMgmtHandler::CLUSTER,
                groups::GroupsHandler::CLUSTER,
                user_label::CLUSTER,
                binding::CLUSTER,
                net_comm::cluster(net_comm::NetworkType::Ethernet),
                eth_diag::EthDiagHandler::CLUSTER,
                // OTA clusters present on every variant (see `NODE`).
                OTA_PROVIDER_CLUSTER,
                OTA_REQUESTOR_CLUSTER,
                // Diagnostic Logs present on every variant (see `NODE`).
                DIAGNOSTIC_LOGS_CLUSTER,
                // ICD Management present on every variant (see `NODE`).
                ICD_MGMT_CLUSTER,
            ),
            &[on_off::FULL_CLUSTER.id],
        ),
        EP1,
        EP2,
    ],
};

/// The Data Model handler + meta-data for our Matter device.
/// The handler is the root endpoint 0 handler plus the on-off and unit testing handlers.
// The test-fixture function is intentionally a wide top-level
// composition root — every additional cluster handler we wire grows
// the parameter list. Suppressing here is cleaner than abstracting.
#[allow(clippy::too_many_arguments)]
fn data_model<'a, OH: OnOffHooks, LH: LevelControlHooks>(
    matter: &'a Matter<'a>,
    node: &'static Node<'static>,
    gen_diag: &'a dyn GenDiag,
    mut rand: impl Rng + Copy,
    unit_testing_data: &'a Mutex<UnitTestingHandlerData>,
    on_off_1: &'a OnOffHandler<'a, OH, LH>,
    on_off_2: &'a OnOffHandler<'a, OH, LH>,
    scenes_1: ScenesHandler<'a, SCENES_CAPACITY, (&'a OnOffHandler<'a, OH, LH>, ())>,
    scenes_2: ScenesHandler<'a, SCENES_CAPACITY, (&'a OnOffHandler<'a, OH, LH>, ())>,
    user_label_handler: &'a UserLabelHandler<'a, 1, 4>,
    binding_handler_ep0: &'a BindingHandler<'a, 16>,
    binding_handler_ep1: &'a BindingHandler<'a, 16>,
    identify_handler_ep1: &'a IdentifyHandler,
    identify_handler_ep2: &'a IdentifyHandler,
    ota_images: &'a OtaFileImages,
    ota_providers: &'a Providers,
    ota_state: &'a OtaState,
    dlog_buffers: &'a MatterBuffers<2>,
    log_provider: &'a LogFileProvider,
    icd: &'a LitIcd,
    time_sync_handler: &'a TimeSyncHandler<'a>,
) -> impl DataModel + 'a {
    (
        node,
        endpoints::EthSysHandlerBuilder::new()
            .gen_diag(gen_diag)
            .netif_diag(&SysNetifs)
            .build(matter, rand)
            // TimeSync with the `TIME_ZONE` feature: shadows the plain
            // TimeSync handler inside the sys chain above (chained-later =
            // matched-first), adding SetTimeZone/SetDSTOffset storage, the
            // transition-event timer and list persistence. The shadowed
            // handler's own background task is inert.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == TimeSyncHandler::CLUSTER.id,
                Async(time_sync::HandlerAdaptor(time_sync_handler)),
            )
            // Groups handler at the root endpoint. The library-level
            // `with_*_sys()` chain in `rs-matter/src/dm/endpoints.rs`
            // intentionally does *not* bind Groups at root anymore —
            // Groups is not part of the Root Node device type
            // (Matter Device Library). We re-add it here
            // because the `TestGroupMessaging` YAML test exercises
            // group-addressed writes against root-endpoint
            // attributes (e.g. `BasicInformation::NodeLabel`), which
            // requires this endpoint to be a member of the target
            // multicast group via per-endpoint Groups membership
            // (App Cluster Spec). The matching metadata entry
            // is in `NODE` and `NODE_BINFO_PROVISIONAL` above.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == groups::GroupsHandler::CLUSTER.id,
                Async(groups::GroupsHandler::new(Dataver::new_rand(&mut rand), matter).adapt()),
            )
            // Groupcast at the root endpoint - the unified group-management
            // interface over the same per-fabric group table Groups uses.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == groupcast::GroupcastHandler::CLUSTER.id,
                Async(
                    GroupcastHandler::new(
                        Dataver::new_rand(&mut rand),
                        matter,
                        groupcast::Feature::all(),
                    )
                    .adapt(),
                ),
            )
            // UserLabel handler at the root endpoint. Wired here for
            // the same per-fixture-exception reason as Groups above:
            // `TestUserLabelClusterConstraints` and the persistence-
            // focused `TestUserLabelCluster` write / read the cluster
            // at `endpoint: 0`. The handler is owned by `main`; we
            // hand it in by reference here and wrap it with
            // `user_label::HandlerAdaptor` (rather than the
            // owning-`.adapt()`) so the chain doesn't take ownership.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == user_label::CLUSTER.id,
                Async(user_label::HandlerAdaptor(user_label_handler)),
            )
            // Binding handler at the root endpoint — owned by main,
            // borrowed by reference into the chain.
            // `TestBinding` exercises writes against EP0.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == binding::CLUSTER.id,
                Async(binding::HandlerAdaptor(binding_handler_ep0)),
            )
            // Clusters for Endpoint 1
            .chain(
                |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            // Identify at EP1 — owned by `main`, borrowed by reference into
            // the chain, because the EP1 Groups handler below also borrows
            // it for `AddGroupIfIdentifying`.
            .chain(
                |e, c| e == 1 && c == identify::CLUSTER.id,
                Async(identify::HandlerAdaptor(identify_handler_ep1)),
            )
            .chain(
                |e, c| e == 1 && c == groups::GroupsHandler::CLUSTER.id,
                Async(
                    groups::GroupsHandler::new_with_identify(
                        Dataver::new_rand(&mut rand),
                        matter,
                        identify_handler_ep1,
                    )
                    .adapt(),
                ),
            )
            .chain(
                |e, c| e == 1 && c == fixed_label::CLUSTER.id,
                Async(
                    FixedLabelHandler::new(Dataver::new_rand(&mut rand), FIXED_LABELS_EP1).adapt(),
                ),
            )
            // Binding handler at EP1 — same registry as EP0,
            // separate facade so the per-cluster-instance Dataver
            // stays granular per Matter Core Spec.
            .chain(
                |e, c| e == 1 && c == binding::CLUSTER.id,
                Async(binding::HandlerAdaptor(binding_handler_ep1)),
            )
            .chain(
                |e, c| e == 1 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off_1)),
            )
            .chain(
                |e, c| e == 1 && c == SCENES_FULL_CLUSTER.id,
                scenes_1.adapt(),
            )
            .chain(
                |e, c| e == 1 && c == LaundryWasherModeLogic::CLUSTER.id,
                Async(laundry_washer_mode::HandlerAdaptor(ModeHandler::new(
                    Dataver::new_rand(&mut rand),
                    rs_matter::persist::VENDOR_KEYS_START + 0x12,
                    LaundryWasherModeLogic::new(),
                ))),
            )
            .chain(
                |e, c| e == 1 && c == UnitTestingHandler::CLUSTER.id,
                Async(
                    UnitTestingHandler::new(Dataver::new_rand(&mut rand), unit_testing_data)
                        .adapt(),
                ),
            )
            // (mostly) Similar Clusters for Endpoint 2
            .chain(
                |e, c| e == 2 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            // Identify + Groups at EP2, coupled the same way as EP1 above.
            .chain(
                |e, c| e == 2 && c == identify::CLUSTER.id,
                Async(identify::HandlerAdaptor(identify_handler_ep2)),
            )
            .chain(
                |e, c| e == 2 && c == groups::GroupsHandler::CLUSTER.id,
                Async(
                    groups::GroupsHandler::new_with_identify(
                        Dataver::new_rand(&mut rand),
                        matter,
                        identify_handler_ep2,
                    )
                    .adapt(),
                ),
            )
            .chain(
                |e, c| e == 2 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off_2)),
            )
            .chain(
                |e, c| e == 2 && c == SCENES_FULL_CLUSTER.id,
                scenes_2.adapt(),
            )
            // OTA Software Update Provider on the root endpoint (OTA role). The
            // handler is always present but only matched when `NODE` declares
            // the cluster (gated behind `--filepath`), so it is inert otherwise.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == OTA_PROVIDER_CLUSTER.id,
                OtaProviderHandler::new(Dataver::new_rand(&mut rand), matter, ota_images).adapt(),
            )
            // OTA Software Update Requestor on the root endpoint (OTA role).
            // Inert unless an and an
            // `AnnounceOTAProvider` arrives; the actual download is driven by
            // `run_ota_requestor` in `main`.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == OTA_REQUESTOR_CLUSTER.id,
                Async(
                    OtaRequestorHandler::new(
                        Dataver::new_rand(&mut rand),
                        matter,
                        ota_providers,
                        ota_state,
                    )
                    .adapt(),
                ),
            )
            // Diagnostic Logs on the root endpoint. The handler's `run` hook (BDX
            // streaming) is driven as part of this chain by `im.run()`.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == DIAGNOSTIC_LOGS_CLUSTER.id,
                DiagLogsHandler::new(
                    Dataver::new_rand(&mut rand),
                    matter,
                    dlog_buffers,
                    log_provider,
                )
                .adapt(),
            )
            // ICD Management (Check-In Protocol) on the root endpoint.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == ICD_MGMT_CLUSTER.id,
                Async(LitIcdMgmtHandler::new(Dataver::new_rand(&mut rand), matter, icd).adapt()),
            )
            // PowerSource on the root endpoint; the fixture is mains-powered.
            .chain(
                |e, c| e == ROOT_ENDPOINT_ID && c == power_source::CLUSTER.id,
                Async(
                    PowerSourceHandler::new(
                        Dataver::new_rand(&mut rand),
                        &PowerSourceConfig::MAINS,
                    )
                    .adapt(),
                ),
            )
            // Second PowerSource instance on EP1 (see `POWER_SOURCE_EP1`).
            .chain(
                |e, c| e == 1 && c == power_source::CLUSTER.id,
                Async(
                    PowerSourceHandler::new(Dataver::new_rand(&mut rand), &POWER_SOURCE_EP1)
                        .adapt(),
                ),
            ),
    )
}

/// Parse an optional `--app-pipe <path>` CLI override. When present, the CHIP
/// Python test framework writes JSON command lines to that path; we spin up
/// an OS-thread reader to act on them.
fn parse_app_pipe_override() -> Option<String> {
    args::parse_arg_opt_override("--app-pipe", |s| s.to_string())
}

/// Parse an optional `--enable-key <hex>` CLI override. The argument is a
/// 32-character hex string (16 bytes) that the device will accept as the
/// `TestEventTrigger` enable-key. Used by `TC_TestEventTrigger`.
fn parse_enable_key_override() -> Option<[u8; 16]> {
    args::parse_arg_opt_override("--enable-key", |s| s.to_string()).and_then(|hex| {
        if hex.len() != 32 {
            return None;
        }
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(out)
    })
}

/// `GenDiag` implementation that ties `TestEventTriggersEnabled` and
/// `TestEventTrigger` to a configured 16-byte enable key. Uptime falls back
/// to the library default impl on `()`. Per Matter Core Spec, the
/// command must:
///
/// - reject an all-zero `enableKey` with `ConstraintError`,
/// - reject a key mismatch with `ConstraintError`,
/// - reject an unrecognised `eventTrigger` with `InvalidCommand`.
///
/// We accept the canonical CHIP test trigger `0xFFFF_FFFF_FFF1_0000` (mirrors
/// the Linux `SampleTestEventTriggerDelegate` so `TC_TestEventTrigger` step
/// `correct_key_valid_code` succeeds).
struct TestEventTriggerDiag {
    enable_key: [u8; 16],
    /// The shared ICD state, so the counter-invalidation triggers can jump the
    /// Check-In counter in place.
    icd: &'static LitIcd,
}

/// Fires when a counter-invalidation trigger moved the persist boundary, asking
/// the async drainer to write it to KV.
static ICD_COUNTER_PERSIST_NOTIFY: Notification<CriticalSectionRawMutex> = Notification::new();

impl GenDiag for TestEventTriggerDiag {
    fn test_event_triggers_enabled(&self) -> Result<bool, DmError> {
        Ok(true)
    }

    fn test_event_trigger(&self, key: &[u8], trigger: u64) -> Result<(), DmError> {
        if key.iter().all(|&b| b == 0) || key != self.enable_key {
            return Err(ImStatusErrorCode::ConstraintError.into());
        }
        // Mirror CHIP's `SampleTestEventTriggerDelegate`: the canonical CHIP
        // test trigger code is accepted by `TC_TestEventTrigger`.
        const TC_TEST_EVENT_TRIGGER: u64 = 0xFFFF_FFFF_FFF1_0000;
        // SoftwareDiagnostics `SoftwareFault` test trigger (Matter Core Spec).
        // `TC_DGSW_2_2` invokes this trigger and then waits for a
        // `SoftwareFault` event. We signal `SW_FAULT_NOTIFY` so the
        // top-level async task can emit the event (the trait method
        // itself is sync and has no event-emitter context).
        const SW_FAULT_TRIGGER: u64 = 0x0034_0000_0000_0000;

        // The non-ICD triggers are sent verbatim, so match them on the raw value
        // (their high bytes are significant — masking would corrupt them).
        match trigger {
            TC_TEST_EVENT_TRIGGER => return Ok(()),
            SW_FAULT_TRIGGER => {
                SW_FAULT_NOTIFY.notify();
                return Ok(());
            }
            _ => {}
        }

        // The ICD triggers (only) carry the target endpoint in bits 32..48
        // (`send_test_event_triggers`); clear them before matching, mirroring
        // CHIP's `clearEndpointInEventTrigger`.
        let trigger = trigger & !(0xFFFF << 32);
        // ICD Management "add/remove active-mode requirement" triggers
        // (`TC_ICDM_3_1`). rs-matter is not a real ICD that idles, so these are
        // accepted as no-ops — the test only checks the command succeeds.
        const ICD_ADD_ACTIVE_MODE_REQ: u64 = 0x0046_0000_0000_0001;
        const ICD_REMOVE_ACTIVE_MODE_REQ: u64 = 0x0046_0000_0000_0002;
        // ICD Check-In counter invalidation (`TC_ICDManagementCluster`): jump the
        // counter by half / all of its range so outstanding values are voided.
        const ICD_INVALIDATE_HALF_COUNTER: u64 = 0x0046_0000_0000_0003;
        const ICD_INVALIDATE_ALL_COUNTER: u64 = 0x0046_0000_0000_0004;
        // Force the maximum Check-In back-off state; rs-matter does not back off,
        // so this is a no-op the test only expects to succeed.
        const ICD_FORCE_MAX_CHECK_IN_BACKOFF: u64 = 0x0046_0000_0000_0005;
        match trigger {
            ICD_ADD_ACTIVE_MODE_REQ
            | ICD_REMOVE_ACTIVE_MODE_REQ
            | ICD_FORCE_MAX_CHECK_IN_BACKOFF => Ok(()),
            ICD_INVALIDATE_HALF_COUNTER => {
                if self.icd.invalidate_counter(u32::MAX / 2) {
                    ICD_COUNTER_PERSIST_NOTIFY.notify();
                }
                Ok(())
            }
            ICD_INVALIDATE_ALL_COUNTER => {
                if self.icd.invalidate_counter(u32::MAX) {
                    ICD_COUNTER_PERSIST_NOTIFY.notify();
                }
                Ok(())
            }
            _ => Err(ImStatusErrorCode::InvalidCommand.into()),
        }
    }
}

/// Drains [`SW_FAULT_NOTIFY`] and emits a stub
/// `SoftwareDiagnostics::SoftwareFault` event each time it fires. Bridges
/// the sync `GenDiag::test_event_trigger` trait method (which can't carry
/// an event-emitter context) to the async event-emission path on
/// `InteractionModel`. The emitted event's fields (`id`, `name`,
/// `faultRecording`) are vendor-defined; we ship plausible stub values
/// that satisfy `TC_DGSW_2_2`'s `validate_soft_fault_event_data` shape
/// checks (uint64 / Utf8 / OctetStr).
async fn emit_software_fault_on_trigger<E>(emitter: &E) -> Result<(), Error>
where
    E: rs_matter::dm::EventEmitter,
{
    loop {
        SW_FAULT_NOTIFY.wait().await;

        let res = SoftwareFault::emit_for(emitter, ROOT_ENDPOINT_ID, |b| {
            b.id(1)?
                .name(Some("rs-matter system_tests"))?
                .fault_recording(Some(rs_matter::tlv::Octets::new(&[])))?
                .end()
        });

        match res {
            Ok(_) => info!("TestEventTrigger: emitted SoftwareDiagnostics::SoftwareFault event"),
            Err(e) => warn!(
                "TestEventTrigger: failed to emit SoftwareFault event: {:?}",
                e
            ),
        }
    }
}

/// Drains [`ICD_COUNTER_PERSIST_NOTIFY`] and persists the ICD Check-In counter
/// boundary each time a counter-invalidation trigger moves it. The trigger
/// itself jumps the in-RAM counter synchronously (so the immediate `ICDCounter`
/// read is correct); only the KV write is deferred here.
async fn persist_icd_counter_on_trigger(
    icd: &LitIcd,
    kv: &impl KvBlobStoreAccess,
) -> Result<(), Error> {
    loop {
        ICD_COUNTER_PERSIST_NOTIFY.wait().await;
        kv.access(|store, buf| icd.persist_counter(store, buf))?;
    }
}

/// The BDX file designator for the single OTA image we serve (also reused as the
/// `UpdateToken`, which it fits at 19 bytes within the spec's 8..=32 bound).
const OTA_FILE_DESIGNATOR: &str = "rs-matter-ota-image";

/// A file-backed [`OtaImagesRegistry`] + [`OtaImages`] for the OTA Provider role:
/// it offers, and serves over BDX, the single Matter OTA image file given via
/// `--filepath`, as its header describes it. Inert without a path.
struct OtaFileImages {
    path: Option<String>,
    /// The prefix and the header of the image file.
    header: std::vec::Vec<u8>,
    size: u64,
}

impl OtaFileImages {
    fn new(path: Option<String>) -> Self {
        let (header, size) = path
            .as_ref()
            .map(|path| {
                let image = std::fs::read(path).expect("Cannot read the OTA image file");
                let (_, payload_offset) =
                    OtaImageHeader::decode(&image).expect("Not a Matter OTA image file");

                (image[..payload_offset].to_vec(), image.len() as u64)
            })
            .unwrap_or_default();

        Self { path, header, size }
    }
}

impl OtaImagesRegistry for OtaFileImages {
    async fn query<'b>(
        &self,
        _requestor: OtaRequestorId,
        _vendor_id: u16,
        _product_id: u16,
        current_version: u32,
        _requestor_can_consent: bool,
        buf: &'b mut [u8],
    ) -> OtaQueryOutcome<'b> {
        if self.path.is_none() {
            return OtaQueryOutcome::NotAvailable;
        }

        let Ok((header, _)) = OtaImageHeader::decode(&self.header) else {
            return OtaQueryOutcome::NotAvailable;
        };

        // Any vendor and product, like CHIP's single-file provider: the upstream
        // test image is for VID 0xDEAD / PID 0xBEEF.
        if !header.is_update_for(current_version) {
            return OtaQueryOutcome::NotAvailable;
        }

        let Some((version_str, buf)) = copy_str(buf, header.software_version_str) else {
            return OtaQueryOutcome::NotAvailable;
        };
        let Some((file_designator, _)) = copy_str(buf, OTA_FILE_DESIGNATOR) else {
            return OtaQueryOutcome::NotAvailable;
        };

        OtaQueryOutcome::Available(OtaImageMeta {
            version: header.software_version,
            version_str,
            file_designator,
            update_token: OTA_FILE_DESIGNATOR.as_bytes(),
            user_consent_needed: false,
        })
    }
}

impl OtaImages for OtaFileImages {
    async fn size(&self, file_designator: &[u8]) -> Option<u64> {
        (self.path.is_some() && file_designator == OTA_FILE_DESIGNATOR.as_bytes())
            .then_some(self.size)
    }

    async fn read(
        &self,
        file_designator: &[u8],
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, Error> {
        use std::io::{Read, Seek, SeekFrom};

        if file_designator != OTA_FILE_DESIGNATOR.as_bytes() {
            return Err(rs_matter::error::ErrorCode::NotFound.into());
        }
        let Some(path) = &self.path else {
            return Err(rs_matter::error::ErrorCode::NotFound.into());
        };

        let mut f = std::fs::File::open(path).map_err(|_| rs_matter::error::ErrorCode::NotFound)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| rs_matter::error::ErrorCode::Invalid)?;
        let n = f
            .read(buf)
            .map_err(|_| rs_matter::error::ErrorCode::Invalid)?;

        Ok(n)
    }
}

/// Copy `s` to the start of `buf`, returning the copy and the rest of `buf`.
fn copy_str<'b>(buf: &'b mut [u8], s: &str) -> Option<(&'b str, &'b mut [u8])> {
    let (head, rest) = buf.split_at_mut_checked(s.len())?;
    head.copy_from_slice(s.as_bytes());

    Some((core::str::from_utf8(head).ok()?, rest))
}

/// A file-backed [`DiagLogs`] for the `TestDiagnosticLogs` itest:
/// each [`IntentEnum`] maps to a log-file path (given via CLI), read fresh on
/// every request so the test can rewrite a file between queries and have the
/// next query observe the new size/content.
struct LogFileProvider {
    end_user_support: Option<String>,
    network_diagnostics: Option<String>,
    crash: Option<String>,
}

impl LogFileProvider {
    fn new(
        end_user_support: Option<String>,
        network_diagnostics: Option<String>,
        crash: Option<String>,
    ) -> Self {
        Self {
            end_user_support,
            network_diagnostics,
            crash,
        }
    }

    fn path(&self, intent: IntentEnum) -> Option<&str> {
        match intent {
            IntentEnum::EndUserSupport => self.end_user_support.as_deref(),
            IntentEnum::NetworkDiag => self.network_diagnostics.as_deref(),
            IntentEnum::CrashLogs => self.crash.as_deref(),
        }
    }
}

impl DiagLogs for LogFileProvider {
    async fn size(&self, intent: IntentEnum) -> Option<u64> {
        // Fresh `metadata` (not cached): the test rewrites files between queries.
        let path = self.path(intent)?;
        std::fs::metadata(path).ok().map(|m| m.len())
    }

    async fn read(
        &self,
        intent: IntentEnum,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, DmError> {
        use std::io::{Read, Seek, SeekFrom};

        let path = self.path(intent).ok_or(ImStatusErrorCode::NotFound)?;

        let mut f = std::fs::File::open(path).map_err(|_| ImStatusErrorCode::NotFound)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| ImStatusErrorCode::Failure)?;
        let n = f.read(buf).map_err(|_| ImStatusErrorCode::Failure)?;

        Ok(n)
    }
}

/// OTA Requestor role (active only when `--otaDownloadPath` is given): on each
/// `AnnounceOTAProvider`, query the announced provider, download its image over
/// BDX, write the payload following the OTA header to the download path, and
/// print "OTA image downloaded" (the line the test harness waits for).
async fn run_ota_requestor(
    matter: &Matter<'_>,
    crypto: impl Crypto,
    providers: &Providers,
    ota_state: &OtaState,
    notifier: impl AttrChangeNotifier + EventEmitter,
    download_path: Option<String>,
) -> Result<(), Error> {
    let Some(download_path) = download_path else {
        // Not the requestor role — idle forever so the `select` never picks us.
        core::future::pending::<()>().await;
        unreachable!()
    };

    loop {
        // Wake on an `AnnounceOTAProvider` (or any provider-set change).
        providers.wait_changed().await;

        // Drain the announced set up front so a provider announced while a download
        // is in progress is processed on the next pass rather than lost to a clear.
        for provider in providers.take_announced() {
            if let Err(e) = download_image(
                matter,
                &crypto,
                &provider,
                ota_state,
                &notifier,
                &download_path,
            )
            .await
            {
                warn!(
                    "OTA: download from 0x{:016x} failed: {:?}",
                    provider.node_id, e
                );
            }
        }
    }
}

/// Query `provider`, download the offered image over BDX, and write its checked
/// payload to `download_path`.
async fn download_image(
    matter: &Matter<'_>,
    crypto: &impl Crypto,
    provider: &Provider,
    ota_state: &OtaState,
    notifier: impl AttrChangeNotifier + EventEmitter,
    download_path: &str,
) -> Result<(), Error> {
    use std::io::Write;

    let update = ota_state.initiate_update(&notifier);
    update.querying();

    // Copy out the `bdx://` image URI before the response buffer is released.
    let mut uri_buf = [0u8; 256];
    let found = provider
        .query(matter, crypto, OTA_PROTOCOLS, None, false, |resp| {
            if resp.status()? != StatusEnum::UpdateAvailable {
                return Ok(None);
            }
            let uri = resp.image_uri()?.ok_or(ErrorCode::InvalidData)?.as_bytes();
            uri_buf
                .get_mut(..uri.len())
                .ok_or(ErrorCode::NoSpace)?
                .copy_from_slice(uri);

            Ok(Some((uri.len(), resp.software_version()?)))
        })
        .await?;

    let Some((uri_len, version)) = found else {
        return Ok(());
    };
    if let Some(version) = version {
        update.set_target_version(version);
    }
    let uri = core::str::from_utf8(&uri_buf[..uri_len]).map_err(|_| ErrorCode::InvalidData)?;
    let (node_id, fd) = parse_bdx_url(uri)?;

    update.downloading(Some(0));

    // No vendor or product check: the upstream test image is for 0xDEAD / 0xBEEF.
    let exchange = Exchange::initiate(matter, crypto, provider.fab_idx, node_id).await?;
    let mut reader = exchange
        .download(fd.as_bytes(), None, OTA_MAX_BLOCK_SIZE)
        .await?;

    let mut header_buf = [0u8; 512];
    let header = OtaImageHeader::load(&mut reader, &mut header_buf).await?;
    if header.image_digest_type != OTA_IMAGE_DIGEST_SHA256 {
        return Err(ErrorCode::InvalidData.into());
    }

    // Write the payload as it arrives, hashing it on the way.
    let mut file = std::fs::File::create(download_path).map_err(|_| ErrorCode::Invalid)?;
    let mut hasher = crypto.hash()?;
    let mut remaining = header.payload_size;
    let mut buf = [0u8; 1024];

    while remaining > 0 {
        let len = remaining.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..len]).await?;
        if n == 0 {
            // The transfer ended before the payload did.
            return Err(ErrorCode::InvalidData.into());
        }

        hasher.update(&buf[..n])?;
        file.write_all(&buf[..n]).map_err(|_| ErrorCode::Invalid)?;
        remaining -= n as u64;
    }

    // Nothing may follow the payload; reading to the end completes the transfer.
    if reader.read(&mut buf).await? != 0 {
        return Err(ErrorCode::InvalidData.into());
    }

    let mut digest = CryptoSensitive::new();
    hasher.finish(&mut digest)?;
    if digest.access().as_slice() != header.image_digest.0 {
        return Err(ErrorCode::InvalidData.into());
    }

    update.applying();
    // The exact substring the harness's `WaitForMessage` blocks on.
    info!("OTA image downloaded");
    update.complete();

    Ok(())
}
