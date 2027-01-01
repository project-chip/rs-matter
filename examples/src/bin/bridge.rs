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

//! An example Matter Bridge that bridges two fictitious non-Matter devices as On-Off (Lamp) Matter devices.
//! The example operates over Ethernet for simplicity, but the concrete network protocol is orthogonal to
//! the notion of a Matter bridge anyway.
#![recursion_limit = "256"]

use core::pin::pin;

use rand::Rng;

use rs_matter::crypto::{default_crypto, Crypto};
use rs_matter::dm::clusters::app::level_control::LevelControlHooks;
use rs_matter::dm::clusters::app::on_off::{self, test::TestOnOffDeviceLogic, OnOffHooks};
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _};
use rs_matter::dm::clusters::groupcast::{self, GroupcastHandler};
use rs_matter::dm::clusters::groups::{self, ClusterHandler as _};
use rs_matter::dm::devices::test::{DAC_PRIVKEY, TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::devices::{DEV_TYPE_AGGREGATOR, DEV_TYPE_BRIDGED_NODE, DEV_TYPE_ON_OFF_LIGHT};
use rs_matter::dm::endpoints::ROOT_ENDPOINT_ID;
use rs_matter::dm::networks::SysNetifs;
use rs_matter::dm::{
    Async, Cluster, DataModel, Dataver, DmError, EmptyHandler, Endpoint, InvokeContext, Node,
    ReadContext,
};
use rs_matter::error::Error;
use rs_matter::persist::DirKvBlobStore;
use rs_matter::tlv::{TLVBuilderParent, Utf8StrBuilder};
use rs_matter::{clusters, devices, root_endpoint, with, Matter};

pub use rs_matter::dm::clusters::decl::bridged_device_basic_information::{
    self, ClusterHandler as _, KeepActiveRequest,
};

use rs_matter::dm::networks::eth::EthNetwork;
use rs_matter::stack::eth::PreexistingEthernet;
use rs_matter::stack::net::std::StdNetStack;
use rs_matter::stack::MatterStack;
use rs_matter::utils::init::InitMaybeUninit;

use static_cell::StaticCell;

#[path = "../common/mdns.rs"]
mod mdns;

/// The bump allocator size of the stack, in bytes.
///
/// If it is not enough, the stack panics while it starts. The futures of an
/// unoptimized build are much bigger than those of an optimized one.
const BUMP_SIZE: usize = 32 * 1024;

/// The stack is allocated statically to avoid program stack blowups.
static MATTER_STACK: StaticCell<MatterStack<BUMP_SIZE, EthNetwork>> = StaticCell::new();

fn main() -> Result<(), Error> {
    env_logger::init_from_env(
        env_logger::Env::default().filter_or(env_logger::DEFAULT_FILTER_ENV, "info"),
    );

    let stack = MATTER_STACK.uninit().init_with(MatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));

    // Persistence
    let mut store = DirKvBlobStore::new_default();

    // Create the crypto instance
    let crypto = default_crypto(rand::rng(), DAC_PRIVKEY);

    let mut rand = crypto.rand()?;

    // Re-hydrate the persisted state. If the device is not commissioned yet, this also
    // prints the QR text and code to the console and enables basic commissioning.
    futures_lite::future::block_on(stack.startup(&crypto, &mut store))?;

    // Bind the KV access object (the KV scratch buffer lives in `Matter`).
    let kv = stack.kv(store);

    // Our on-off clusters
    let on_off_handler_ep2 = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        2,
        rs_matter::persist::VENDOR_KEYS_START + 0x10,
        TestOnOffDeviceLogic::new(false),
    );
    let on_off_handler_ep3 = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        3,
        rs_matter::persist::VENDOR_KEYS_START + 0x11,
        TestOnOffDeviceLogic::new(false),
    );

    // Run the stack, which adds the operational network clusters of endpoint 0 by itself
    let matter = pin!(stack.run_eth(
        PreexistingEthernet::new(
            // The UDP sockets of the node
            StdNetStack::new(),
            // The network interfaces of the host
            SysNetifs,
            // No Ethernet diagnostics to report
            &(),
            mdns::create_mdns(),
        ),
        &crypto,
        data_model(
            stack.matter(),
            rand,
            &on_off_handler_ep2,
            &on_off_handler_ep3
        ),
        kv,
        // No user task to run
        (),
    ));

    // Run with a simple `block_on`. Any local executor would do.
    futures_lite::future::block_on(matter)
}

/// The node hosts a Groups server, so it must support listening to groups.
const GROUPCAST_FEATURES: groupcast::Feature =
    groupcast::Feature::LISTENER.union(groupcast::Feature::PER_GROUP);

/// The Groupcast cluster of the root endpoint.
const GROUPCAST_CLUSTER: Cluster<'static> = groupcast::cluster(GROUPCAST_FEATURES);

/// The Node meta-data describing our Matter device.
const NODE: Node<'static> = Node {
    endpoints: &[
        // The root (0) endpoint - as usual.
        root_endpoint!(eth, acl(aux); GROUPCAST_CLUSTER),
        // When the node contains one or more bridged endpoints, we need
        // at least one endpoint that would serve as the aggregator endpoint and will thus
        // enumerate all bridged endpoints which are bridged e.g. using the same technology.
        //
        // Optionally, the aggregator can declare and implement the `Actions` cluster
        // (see below in the handler the meaning of this cluster).
        // In any case, this endpoint must be of the Aggregator device type.
        Endpoint::new(
            1,
            devices!(DEV_TYPE_AGGREGATOR),
            clusters!(desc::DescHandler::CLUSTER),
        ),
        // This is the first bridged device. It could have any ID as long as it is not 0 or 1.
        //
        // The Matter Bridge needs to declare as many endpoints as there are bridged devices.
        // If the bridged devices can vary over time, rather than using a static `Node`
        // definition, one could use an `(Async)MetaData` implementation that returns a node
        // which references the endpoints off from a `Vec` or a `rs_matter::utils::storage::Vec`.
        Endpoint::new(
            2,
            devices!(DEV_TYPE_ON_OFF_LIGHT, DEV_TYPE_BRIDGED_NODE),
            clusters!(
                desc::DescHandler::CLUSTER,
                groups::GroupsHandler::CLUSTER,
                BridgedHandler::CLUSTER,
                TestOnOffDeviceLogic::CLUSTER
            ),
        ),
        // This is the second bridged device.
        //
        // It could have a completely different device type, yet here - for simplicity - we
        // just declare another lamp.
        Endpoint::new(
            3,
            devices!(DEV_TYPE_ON_OFF_LIGHT, DEV_TYPE_BRIDGED_NODE),
            clusters!(
                desc::DescHandler::CLUSTER,
                groups::GroupsHandler::CLUSTER,
                BridgedHandler::CLUSTER,
                TestOnOffDeviceLogic::CLUSTER
            ),
        ),
    ],
};

/// The Data Model handler + meta-data for our Matter Bridge.
fn data_model<'a, OH: OnOffHooks, LH: LevelControlHooks>(
    matter: &'a Matter<'a>,
    mut rand: impl Rng + Copy,
    on_off_ep2: &'a on_off::OnOffHandler<'a, OH, LH>,
    on_off_ep3: &'a on_off::OnOffHandler<'a, OH, LH>,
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
                |e, c| e == ROOT_ENDPOINT_ID && c == GROUPCAST_CLUSTER.id,
                Async(
                    GroupcastHandler::new(Dataver::new_rand(&mut rand), matter, GROUPCAST_FEATURES)
                        .adapt(),
                ),
            )
            // The next chain is the handler for the "aggregator" endpoint 1.
            //
            // Note how the descriptor cluster is a bit different compared to the normal ones.
            // The `Aggregator` descriptor cluster takes care of declaring all bridged endpoints
            // as such.
            //
            // Implementing the "Actions" cluster (and declaring it in the ep1 meta-data)
            // would allow one to designate locations/areas to the bridged devices. However, this is
            // not yet supported by Google home and Apple, as per
            // https://www.1home.io/docs/en/server/configure-devices#manage-rooms
            .chain(
                |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new_aggregator(Dataver::new_rand(&mut rand)).adapt()),
            )
            // The following chains are the handlers for the bridged devices corresponding to ep 2 and ep3.
            //
            // In addition to the usual clusters, every bridged endpoint needs to implement the
            // "Bridged" cluster as well.
            //
            // Note also that we are re-using here the ready-made `OnOffHandler` from `rs-matter` for demoing purposes.
            // In production setups, user is expected to define their own handler for their bridge device cluster(s)
            // which is likely to do remote calls over a proprietary protocol so as to e.g. retrieve the state of
            // the lamp, or to switch it on/off.
            .chain(
                |e, c| e == 2 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 2 && c == groups::GroupsHandler::CLUSTER.id,
                Async(groups::GroupsHandler::new(Dataver::new_rand(&mut rand), matter).adapt()),
            )
            .chain(
                |e, c| e == 2 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off_ep2)),
            )
            .chain(
                |e, c| e == 2 && c == BridgedHandler::CLUSTER.id,
                Async(BridgedHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 3 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 3 && c == groups::GroupsHandler::CLUSTER.id,
                Async(groups::GroupsHandler::new(Dataver::new_rand(&mut rand), matter).adapt()),
            )
            .chain(
                |e, c| e == 3 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off_ep3)),
            )
            .chain(
                |e, c| e == 3 && c == BridgedHandler::CLUSTER.id,
                Async(BridgedHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            ),
    )
}

#[derive(Clone, Debug)]
pub struct BridgedHandler {
    dataver: Dataver,
}

impl BridgedHandler {
    pub const fn new(dataver: Dataver) -> Self {
        Self { dataver }
    }

    pub const fn adapt(self) -> bridged_device_basic_information::HandlerAdaptor<Self> {
        bridged_device_basic_information::HandlerAdaptor(self)
    }
}

impl bridged_device_basic_information::ClusterHandler for BridgedHandler {
    const CLUSTER: Cluster<'static> = bridged_device_basic_information::FULL_CLUSTER
        .with_features(0)
        .with_attrs(with!(required))
        .with_cmds(with!());

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn reachable(&self, _ctx: impl ReadContext) -> Result<bool, DmError> {
        // This is the only mandatory attribute.
        //
        // We always report that the bridged device is reachable,
        // however - in production setup - the user might want to implement
        // true reachability logic here.
        Ok(true)
    }

    fn unique_id<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        _builder: Utf8StrBuilder<P>,
    ) -> Result<P, DmError> {
        todo!()
    }

    fn handle_keep_active(
        &self,
        _ctx: impl InvokeContext,
        _request: KeepActiveRequest<'_>,
    ) -> Result<(), DmError> {
        todo!()
    }

    // Note that at least the `node_label` optional attribute is also good to implement,
    // so that way users can name the bridged devices their own way, using the Matter controller.
}
