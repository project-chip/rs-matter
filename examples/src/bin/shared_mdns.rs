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

//! Two Matter nodes in one process, such as two bridges of one device, with one
//! built-in mDNS responder for both.
//!
//! Each node is an On/Off Light over Ethernet with its own port, discriminator
//! and storage. Each node is served by the shared responder while it runs, and
//! one of them at a time runs it for both. The second node starts 5 s after the
//! first. Once both are commissioned, each resolves the other every 10 s,
//! through the same responder.

use core::pin::pin;

use log::{info, warn};

use rand::rngs::StdRng;
use rand::Rng;

use rs_matter::crypto::{default_crypto, Crypto};
use rs_matter::dm::clusters::app::level_control::LevelControlHooks;
use rs_matter::dm::clusters::app::on_off::{self, test::TestOnOffDeviceLogic, OnOffHooks};
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _};
use rs_matter::dm::devices::test::{DAC_PRIVKEY, TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::devices::DEV_TYPE_ON_OFF_LIGHT;
use rs_matter::dm::endpoints::ROOT_ENDPOINT_ID;
use rs_matter::dm::networks::eth::EthNetwork;
use rs_matter::dm::networks::SysNetifs;
use rs_matter::dm::{Async, DataModel, Dataver, EmptyHandler, Endpoint, Node, RunError};
use rs_matter::pairing::{Spake2pVerifierPassword, Spake2pVerifierPasswordRef};
use rs_matter::persist::DirKvBlobStore;
use rs_matter::stack::eth::PreexistingEthernet;
use rs_matter::stack::mdns::SharedMdns;
use rs_matter::stack::net::std::StdNetStack;
use rs_matter::stack::MatterStack;
use rs_matter::transport::network::mdns::builtin::SharedBuiltinMdns;
use rs_matter::transport::TransportHost;
use rs_matter::utils::futures::{select3, Coalesce};
use rs_matter::utils::init::InitMaybeUninit;
use rs_matter::utils::timers::{Duration, Timer};
use rs_matter::{clusters, devices, root_endpoint, BasicCommData, DevCommData, Matter};

use static_cell::StaticCell;

/// The bump allocator size of each stack, in bytes.
const BUMP_SIZE: usize = 32 * 1024;

/// The ports of the two nodes
const PORTS: [u16; 2] = [5550, 5551];

/// The second node's commissioning data: the test passcode, with another
/// discriminator, so that a commissioner can tell the two nodes apart. Its top
/// four bits differ from those of the first node's (3840), so the manual pairing
/// codes differ too.
const DEV_COMM_2: DevCommData<'static> = DevCommData::Passcode(BasicCommData {
    password: Spake2pVerifierPassword::new_from_ref(Spake2pVerifierPasswordRef::new(
        &20202021_u32.to_le_bytes(),
    )),
    discriminator: 3584,
});

static STACK_1: StaticCell<MatterStack<BUMP_SIZE, EthNetwork>> = StaticCell::new();
static STACK_2: StaticCell<MatterStack<BUMP_SIZE, EthNetwork>> = StaticCell::new();

fn main() -> anyhow::Result<()> {
    env_logger::init_from_env(
        env_logger::Env::default().filter_or(env_logger::DEFAULT_FILTER_ENV, "info"),
    );

    let stack_1 = STACK_1.uninit().init_with(MatterStack::init_with_port(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
        PORTS[0],
    ));
    let stack_2 = STACK_2.uninit().init_with(MatterStack::init_with_port(
        &TEST_DEV_DET,
        DEV_COMM_2,
        &TEST_DEV_ATT,
        PORTS[1],
    ));

    // Each node keeps its state apart
    let mut store_1 = DirKvBlobStore::new(std::env::temp_dir().join("rs-matter-shared-mdns-1"));
    let mut store_2 = DirKvBlobStore::new(std::env::temp_dir().join("rs-matter-shared-mdns-2"));

    // `rand::rng()` is not `Send`
    let crypto = default_crypto(rand::make_rng::<StdRng>(), DAC_PRIVKEY);

    let rand = crypto.rand()?;

    // Prints the QR text and code of each uncommissioned node
    futures_lite::future::block_on(stack_1.startup(&crypto, &mut store_1))?;
    futures_lite::future::block_on(stack_2.startup(&crypto, &mut store_2))?;

    let kv_1 = stack_1.kv(store_1);
    let kv_2 = stack_2.kv(store_2);

    let on_off_1 = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut { rand }),
        1,
        rs_matter::persist::VENDOR_KEYS_START + 0x10,
        TestOnOffDeviceLogic::new(true),
    );
    on_off_1.init(None);

    let on_off_2 = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut { rand }),
        1,
        rs_matter::persist::VENDOR_KEYS_START + 0x10,
        TestOnOffDeviceLogic::new(true),
    );
    on_off_2.init(None);

    // One mDNS responder for both nodes. Each stack is served while it runs,
    // and one of them at a time runs the responder for both
    let mdns = SharedBuiltinMdns::<2>::new();

    let node_1 = pin!(stack_1.run_eth(
        PreexistingEthernet::new(
            StdNetStack::new(),
            SysNetifs,
            &(),
            SharedMdns::new(&mdns, stack_1.matter()),
        ),
        &crypto,
        data_model(stack_1.matter(), rand, &on_off_1),
        kv_1,
        (),
    ));

    let node_2 = stack_2.run_eth(
        PreexistingEthernet::new(
            StdNetStack::new(),
            SysNetifs,
            &(),
            SharedMdns::new(&mdns, stack_2.matter()),
        ),
        &crypto,
        data_model(stack_2.matter(), rand, &on_off_2),
        kv_2,
        (),
    );

    // The second node starts later, as one added while the device runs
    let node_2 = pin!(async {
        Timer::after(Duration::from_secs(5)).await;
        node_2.await
    });

    let probe = pin!(probe([stack_1.matter(), stack_2.matter()]));

    Ok(futures_lite::future::block_on(
        select3(node_1, node_2, probe).coalesce(),
    )?)
}

/// Once both nodes are commissioned, each resolves the other every 10 s
async fn probe(nodes: [&Matter<'_>; 2]) -> Result<(), RunError> {
    loop {
        Timer::after(Duration::from_secs(10)).await;

        for (from, to) in [(0, 1), (1, 0)] {
            let Some((fabric, node_id)) = operational_id(nodes[to]) else {
                continue;
            };

            match nodes[from]
                .transport()
                .resolve_operational_addrs(fabric, node_id)
                .await
            {
                Ok(addrs) => info!("Node {} resolved node {}: {:?}", from + 1, to + 1, addrs),
                Err(e) => warn!("Node {} did not resolve node {}: {:?}", from + 1, to + 1, e),
            }
        }
    }
}

/// The compressed fabric ID and node ID of the first fabric of `matter`, if any
fn operational_id(matter: &Matter<'_>) -> Option<(u64, u64)> {
    let mut id = None;

    matter.with_fabrics(&mut |_, fabrics| {
        id = fabrics
            .iter()
            .next()
            .map(|fabric| (fabric.compressed_fabric_id(), fabric.node_id()));
    });

    id
}

/// The Node meta-data of each of the two nodes
const NODE: Node<'static> = Node {
    endpoints: &[
        root_endpoint!(eth),
        Endpoint::new(
            1,
            devices!(DEV_TYPE_ON_OFF_LIGHT),
            clusters!(desc::DescHandler::CLUSTER, TestOnOffDeviceLogic::CLUSTER),
        ),
    ],
};

/// The Data Model handler + meta-data of a node
fn data_model<'a, OH: OnOffHooks, LH: LevelControlHooks>(
    matter: &'a Matter<'a>,
    mut rand: impl Rng + Copy,
    on_off: &'a on_off::OnOffHandler<'a, OH, LH>,
) -> impl DataModel + 'a {
    (
        NODE,
        EmptyHandler
            .chain(
                |e, _| e == ROOT_ENDPOINT_ID,
                Async(MatterStack::<0, EthNetwork>::root_handler(
                    matter,
                    &(),
                    rand,
                )),
            )
            .chain(
                |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 1 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off)),
            ),
    )
}
