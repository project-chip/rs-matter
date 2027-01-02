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

//! A Matter device advertising a *wireless* Network Commissioning cluster,
//! used to drive the `TC_CNET_4_*` itest suite.
//!
//! It claims the Wi-Fi (`CNET.S.F00`) or Thread (`CNET.S.F01`) feature and
//! serves `ScanNetworks` / `ConnectNetwork` from [`MockNetCtl`], so the whole
//! Network Commissioning surface can be exercised without a radio. Operational
//! traffic still runs over the ordinary UDP socket, exactly as for the Ethernet
//! `system_tests` device - only the cluster's view of the world is wireless.
//!
//! Pass `--thread` (or set `RS_MATTER_WIRELESS_THREAD`) for the Thread
//! flavour; the default is Wi-Fi.
#![allow(clippy::uninlined_format_args)]

use core::pin::pin;

use std::net::UdpSocket;

use async_signal::{Signal, Signals};

use futures_lite::StreamExt;

use rand::Rng;

use rs_matter::crypto::{default_crypto, Crypto};
use rs_matter::dm::clusters::app::level_control::LevelControlHooks;
use rs_matter::dm::clusters::app::on_off::{self, test::TestOnOffDeviceLogic, OnOffHooks};
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _};
use rs_matter::dm::clusters::groupcast::{self, GroupcastHandler};
use rs_matter::dm::clusters::groups::{self, ClusterHandler as _};
use rs_matter::dm::clusters::net_comm::{
    NetCtl, NetCtlStatus, NetworkType, Networks, WirelessCreds,
};
use rs_matter::dm::clusters::thread_diag::ThreadDiag;
use rs_matter::dm::clusters::wifi_diag::{WifiDiag, WirelessDiag};
use rs_matter::dm::devices::test::{DAC_PRIVKEY, TEST_DEV_ATT, TEST_DEV_DET};
use rs_matter::dm::devices::DEV_TYPE_ON_OFF_LIGHT;
use rs_matter::dm::endpoints;
use rs_matter::dm::networks::wireless::{
    NetCtlState, NetCtlWithStatusImpl, ThreadNetworks, WifiNetworks,
};
use rs_matter::dm::networks::{NetChangeNotif, SysNetifs};
use rs_matter::dm::{Async, Cluster, DataModel, Dataver, Endpoint, Node};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::im::{InteractionModel, InteractionModelState};
use rs_matter::pairing::qr::QrTextType;
use rs_matter::pairing::DiscoveryCapabilities;
use rs_matter::persist::{KvBlobStoreAccess, NETWORKS_KEY};
use rs_matter::respond::DefaultResponder;
use rs_matter::sc::pase::MAX_COMM_WINDOW_TIMEOUT_SECS;
use rs_matter::transport::MatterBuffers;
use rs_matter::utils::futures::{select3, Coalesce};
use rs_matter::utils::init::InitMaybeUninit;
use rs_matter::{clusters, devices, root_endpoint, Matter};

use static_cell::StaticCell;

#[path = "../common/mdns.rs"]
mod mdns;

#[path = "../common/args.rs"]
mod args;

#[path = "../common/logging.rs"]
mod logging;

#[path = "../common/mock_net_ctl.rs"]
mod mock_net_ctl;

use mock_net_ctl::MockNetCtl;

/// How many provisioned networks the device can hold. The certification tests
/// add a second network alongside the provisioned one and check the ordering,
/// so this has to be greater than one.
const MAX_NETWORKS: usize = 3;

static MATTER: StaticCell<Matter> = StaticCell::new();
static BUFFERS: StaticCell<MatterBuffers> = StaticCell::new();
static WIFI_STATE: StaticCell<InteractionModelState> = StaticCell::new();
static WIFI_NETWORKS: StaticCell<WifiNetworks<MAX_NETWORKS>> = StaticCell::new();
static THREAD_STATE: StaticCell<InteractionModelState> = StaticCell::new();
static THREAD_NETWORKS: StaticCell<ThreadNetworks<MAX_NETWORKS>> = StaticCell::new();

fn main() -> Result<(), Error> {
    let thread = std::thread::Builder::new()
        .stack_size(550 * 1024)
        .spawn(run)
        .unwrap();
    thread.join().unwrap()
}

fn run() -> Result<(), Error> {
    logging::init();

    // The Wi-Fi and Thread network stores are distinct types, so the node is
    // built out in one of two monomorphisations rather than switched at runtime.
    //
    // The environment variable is how the chip-tool YAML runner selects the
    // flavour: it spawns the device itself and passes it no arguments of ours.
    if args::arg_present("--thread") || std::env::var_os("RS_MATTER_WIRELESS_THREAD").is_some() {
        run_thread()
    } else {
        run_wifi()
    }
}

/// Bring up the Wi-Fi flavour of the node.
fn run_wifi() -> Result<(), Error> {
    // The harness commissions this node on-network, so nothing ever ran the
    // `AddOrUpdateWiFiNetwork` + `ConnectNetwork` pair that a real BLE-Wi-Fi
    // commissioning would. Seed the store so the node presents as already
    // provisioned onto the mock network, which is the state the Network
    // Commissioning tests expect to find it in.
    let mut networks = WifiNetworks::<MAX_NETWORKS>::new();
    Networks::add_or_update(
        &mut networks,
        &WirelessCreds::Wifi {
            ssid: mock_net_ctl::MOCK_WIFI_SSID,
            pass: mock_net_ctl::MOCK_WIFI_PASS,
        },
    )
    .map_err(|_| ErrorCode::InvalidData)?;

    let seed = networks;
    let state = WIFI_STATE.init(InteractionModelState::new());
    let networks = WIFI_NETWORKS.init(WifiNetworks::new());

    let matter = MATTER.uninit().init_with(Matter::init(
        &TEST_DEV_DET,
        args::comm_overrides().into(),
        &TEST_DEV_ATT,
        args::port_override(),
    ));

    // Dump the data model as JSON for `cargo xtask pics`, then exit.
    if args::dump_pics_json(matter, &NODE_WIFI)? {
        return Ok(());
    }

    let buffers = BUFFERS.uninit().init_with(MatterBuffers::init());
    let kv = matter.kv(args::file_kv_store());

    matter.startup(&kv)?;

    seed_networks(&kv, &seed)?;

    let crypto = default_crypto(rand::rng(), DAC_PRIVKEY);
    let mut rand = crypto.rand()?;

    let on_off = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        1,
        rs_matter::persist::VENDOR_KEYS_START + 0x10,
        TestOnOffDeviceLogic::new(true),
    );

    // The mock radio, wrapped so the cluster can report the status of the last
    // scan / connect through `LastNetworkingStatus` and friends.
    let net_ctl_state = NetCtlState::new_with_mutex();
    let net_ctl = NetCtlWithStatusImpl::new(&net_ctl_state, MockNetCtl::new(NetworkType::Wifi));

    // ... and record it as the network we are connected to, so it reads back as
    // `Connected` in the `Networks` attribute.
    NetCtlState::update_with_mutex(
        &net_ctl_state,
        Some(mock_net_ctl::MOCK_WIFI_SSID),
        Ok::<_, rs_matter::dm::clusters::net_comm::NetCtlError>(()),
    )
    .map_err(|_| ErrorCode::InvalidState)?;

    let im = InteractionModel::new(
        matter,
        &crypto,
        buffers,
        data_model_wifi(matter, rand, &on_off, networks, &net_ctl, &net_ctl),
        &kv,
        state,
    );

    futures_lite::future::block_on(im.startup())?;

    let responder = DefaultResponder::new(&im);

    let mut respond = pin!(async { Ok(responder.run::<4, 4>().await?) });
    let mut im_job = pin!(async { Ok(im.run().await?) });

    let socket = async_io::Async::<UdpSocket>::bind(args::bind_addr())?;

    let mut mdns = pin!(mdns::run_mdns(matter, &crypto));
    let mut transport = pin!(async { Ok(matter.run(&crypto, &socket, &socket, &socket).await?) });

    matter.print_standard_qr_text(DiscoveryCapabilities::IP)?;

    if !matter.has_fabrics() {
        matter.print_standard_qr_code(QrTextType::Unicode, DiscoveryCapabilities::IP)?;
        matter.open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, &crypto, &())?;
    }

    #[cfg(not(windows))]
    let mut term_signal = Signals::new([Signal::Term])?;
    #[cfg(windows)]
    let mut term_signal = Signals::new([Signal::Int])?;
    let mut term = pin!(async {
        term_signal.next().await;
        Ok(())
    });

    let all = select3(
        &mut transport,
        &mut mdns,
        select3(&mut respond, &mut im_job, &mut term).coalesce(),
    );

    futures_lite::future::block_on(all.coalesce())
}

/// Bring up the Thread flavour of the node.
fn run_thread() -> Result<(), Error> {
    // As for Wi-Fi above: seed the provisioned Thread network.
    let mut networks = ThreadNetworks::<MAX_NETWORKS>::new();
    Networks::add_or_update(
        &mut networks,
        &WirelessCreds::Thread {
            dataset_tlv: &mock_net_ctl::MOCK_THREAD_DATASET,
        },
    )
    .map_err(|_| ErrorCode::InvalidData)?;

    let seed = networks;
    let state = THREAD_STATE.init(InteractionModelState::new());
    let networks = THREAD_NETWORKS.init(ThreadNetworks::new());

    let matter = MATTER.uninit().init_with(Matter::init(
        &TEST_DEV_DET,
        args::comm_overrides().into(),
        &TEST_DEV_ATT,
        args::port_override(),
    ));

    // Dump the data model as JSON for `cargo xtask pics`, then exit.
    if args::dump_pics_json(matter, &NODE_THREAD)? {
        return Ok(());
    }

    let buffers = BUFFERS.uninit().init_with(MatterBuffers::init());
    let kv = matter.kv(args::file_kv_store());

    matter.startup(&kv)?;

    seed_networks(&kv, &seed)?;

    let crypto = default_crypto(rand::rng(), DAC_PRIVKEY);
    let mut rand = crypto.rand()?;

    let on_off = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        1,
        rs_matter::persist::VENDOR_KEYS_START + 0x11,
        TestOnOffDeviceLogic::new(true),
    );

    let net_ctl_state = NetCtlState::new_with_mutex();
    let net_ctl = NetCtlWithStatusImpl::new(&net_ctl_state, MockNetCtl::new(NetworkType::Thread));

    NetCtlState::update_with_mutex(
        &net_ctl_state,
        Some(&mock_net_ctl::MOCK_THREAD_EXT_PAN_ID),
        Ok::<_, rs_matter::dm::clusters::net_comm::NetCtlError>(()),
    )
    .map_err(|_| ErrorCode::InvalidState)?;

    let im = InteractionModel::new(
        matter,
        &crypto,
        buffers,
        data_model_thread(matter, rand, &on_off, networks, &net_ctl, &net_ctl),
        &kv,
        state,
    );

    futures_lite::future::block_on(im.startup())?;

    let responder = DefaultResponder::new(&im);

    let mut respond = pin!(async { Ok(responder.run::<4, 4>().await?) });
    let mut im_job = pin!(async { Ok(im.run().await?) });

    let socket = async_io::Async::<UdpSocket>::bind(args::bind_addr())?;

    let mut mdns = pin!(mdns::run_mdns(matter, &crypto));
    let mut transport = pin!(async { Ok(matter.run(&crypto, &socket, &socket, &socket).await?) });

    matter.print_standard_qr_text(DiscoveryCapabilities::IP)?;

    if !matter.has_fabrics() {
        matter.print_standard_qr_code(QrTextType::Unicode, DiscoveryCapabilities::IP)?;
        matter.open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, &crypto, &())?;
    }

    #[cfg(not(windows))]
    let mut term_signal = Signals::new([Signal::Term])?;
    #[cfg(windows)]
    let mut term_signal = Signals::new([Signal::Int])?;
    let mut term = pin!(async {
        term_signal.next().await;
        Ok(())
    });

    let all = select3(
        &mut transport,
        &mut mdns,
        select3(&mut respond, &mut im_job, &mut term).coalesce(),
    );

    futures_lite::future::block_on(all.coalesce())
}

/// The node hosts a Groups server, so it must support listening to groups.
const GROUPCAST_FEATURES: groupcast::Feature =
    groupcast::Feature::LISTENER.union(groupcast::Feature::PER_GROUP);

/// The Groupcast cluster of the root endpoint.
const GROUPCAST_CLUSTER: Cluster<'static> = groupcast::cluster(GROUPCAST_FEATURES);

/// The Node meta-data for the Wi-Fi flavour.
const NODE_WIFI: Node<'static> = Node {
    endpoints: &[
        root_endpoint!(wifi, acl(aux); GROUPCAST_CLUSTER),
        Endpoint::new(
            1,
            devices!(DEV_TYPE_ON_OFF_LIGHT),
            clusters!(
                desc::DescHandler::CLUSTER,
                groups::GroupsHandler::CLUSTER,
                TestOnOffDeviceLogic::CLUSTER
            ),
        ),
    ],
};

/// The Node meta-data for the Thread flavour.
const NODE_THREAD: Node<'static> = Node {
    endpoints: &[
        root_endpoint!(thread, acl(aux); GROUPCAST_CLUSTER),
        Endpoint::new(
            1,
            devices!(DEV_TYPE_ON_OFF_LIGHT),
            clusters!(
                desc::DescHandler::CLUSTER,
                groups::GroupsHandler::CLUSTER,
                TestOnOffDeviceLogic::CLUSTER
            ),
        ),
    ],
};

fn data_model_wifi<'a, OH: OnOffHooks, LH: LevelControlHooks, T>(
    matter: &'a Matter<'a>,
    mut rand: impl Rng + Copy,
    on_off: &'a on_off::OnOffHandler<'a, OH, LH>,
    networks: &'a mut WifiNetworks<MAX_NETWORKS>,
    wifi_diag: &'a dyn WifiDiag,
    net_ctl: T,
) -> impl DataModel + 'a
where
    T: NetCtl + NetCtlStatus + WirelessDiag + NetChangeNotif + 'a,
{
    (
        NODE_WIFI,
        endpoints::WifiSysHandlerBuilder::new(networks, net_ctl, wifi_diag)
            .netif_diag(&SysNetifs)
            .build(matter, rand)
            .chain(
                |e, c| e == endpoints::ROOT_ENDPOINT_ID && c == GROUPCAST_CLUSTER.id,
                Async(
                    GroupcastHandler::new(Dataver::new_rand(&mut rand), matter, GROUPCAST_FEATURES)
                        .adapt(),
                ),
            )
            .chain(
                |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 1 && c == groups::GroupsHandler::CLUSTER.id,
                Async(groups::GroupsHandler::new(Dataver::new_rand(&mut rand), matter).adapt()),
            )
            .chain(
                |e, c| e == 1 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off)),
            ),
    )
}

fn data_model_thread<'a, OH: OnOffHooks, LH: LevelControlHooks, T>(
    matter: &'a Matter<'a>,
    mut rand: impl Rng + Copy,
    on_off: &'a on_off::OnOffHandler<'a, OH, LH>,
    networks: &'a mut ThreadNetworks<MAX_NETWORKS>,
    thread_diag: &'a dyn ThreadDiag,
    net_ctl: T,
) -> impl DataModel + 'a
where
    T: NetCtl + NetCtlStatus + WirelessDiag + NetChangeNotif + 'a,
{
    (
        NODE_THREAD,
        endpoints::ThreadSysHandlerBuilder::new(networks, net_ctl, thread_diag)
            .netif_diag(&SysNetifs)
            .build(matter, rand)
            .chain(
                |e, c| e == endpoints::ROOT_ENDPOINT_ID && c == GROUPCAST_CLUSTER.id,
                Async(
                    GroupcastHandler::new(Dataver::new_rand(&mut rand), matter, GROUPCAST_FEATURES)
                        .adapt(),
                ),
            )
            .chain(
                |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 1 && c == groups::GroupsHandler::CLUSTER.id,
                Async(groups::GroupsHandler::new(Dataver::new_rand(&mut rand), matter).adapt()),
            )
            .chain(
                |e, c| e == 1 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off)),
            ),
    )
}

/// Persist `networks` under [`NETWORKS_KEY`] so that `InteractionModel::startup`
/// restores it.
///
/// The harness commissions this node on-network, so nothing ever ran the
/// `AddOrUpdateWiFiNetwork` + `ConnectNetwork` pair that a real BLE-Wi-Fi or
/// BLE-Thread commissioning would, and the Network Commissioning tests expect
/// to find the node already provisioned. Seeding the in-memory store directly
/// would not survive: `startup` resets the store before loading, so the seed
/// has to go through persistence like any other provisioned network.
fn seed_networks<K, N>(kv: &K, networks: &N) -> Result<(), Error>
where
    K: KvBlobStoreAccess,
    N: Networks,
{
    kv.access(|store, buf| {
        let mut blob = [0; 512];

        let Some(len) = networks.save(&mut blob)? else {
            return Ok(());
        };

        Ok(store.store(NETWORKS_KEY, &blob[..len], buf)?)
    })
}
