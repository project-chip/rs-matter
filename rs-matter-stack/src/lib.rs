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

//! The assembly of a node: it organizes the `rs-matter` boilerplate, so that
//! the code on top only provides the data model, the storage and a network driver.
//!
//! A driver brings up a network for as long as it runs a task of the stack, and hands it
//! the objects of that network. See `EthernetDriver`, `WifiDriver`, `ThreadDriver`,
//! `WifiNoNetCommDriver`, `ThreadNoNetCommDriver` and `GattDriver`, and the `Preexisting*`
//! types for a network which is already up.
#![cfg_attr(not(feature = "std"), no_std)]
#![allow(async_fn_in_trait)]
#![allow(unknown_lints)]
#![allow(clippy::declare_interior_mutable_const)]
#![allow(clippy::uninlined_format_args)]
#![warn(clippy::large_futures)]
#![warn(clippy::large_stack_frames)]
#![warn(clippy::large_types_passed_by_value)]

use core::future::Future;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use core::pin::pin;

use cfg_if::cfg_if;

use rs_matter_crypto::{Crypto, Rng};
use rs_matter_dm::clusters::basic_info::BasicInfoConfig;
use rs_matter_dm::clusters::dev_att::DeviceAttestation;
use rs_matter_dm::clusters::gen_comm::{CommPolicy, RegulatoryLocationTypeEnum};
use rs_matter_dm::clusters::gen_diag::{GenDiag, NetifDiag, NetifInfo};
use rs_matter_dm::clusters::net_comm::{remove_networks, NetworkType, Networks};
use rs_matter_dm::clusters::sw_diag::SwDiag;
use rs_matter_dm::endpoints::RootHandler;
use rs_matter_dm::networks::wireless::NetCtlState;
use rs_matter_dm::networks::NetChangeNotif;
use rs_matter_dm_core::persist::{KvBlobStore, KvBlobStoreAccess, NETWORKS_KEY};
use rs_matter_dm_core::{
    AttrChangeNotifier, AttrId, ClusterId, DataModel, DmError, EndptId, RunError, RunErrorCode,
};
use rs_matter_im::{InteractionModel, InteractionModelState, ReportDataHandler};
use rs_matter_node::{DevCommData, Matter, MATTER_PORT};
use rs_matter_pairing::qr::QrTextType;
use rs_matter_pairing::DiscoveryCapabilities;
use rs_matter_respond::{DefaultResponder, ExchangeHandler, Responder};
use rs_matter_sc::pase::{CommWindowError, MAX_COMM_WINDOW_TIMEOUT_SECS};
use rs_matter_transport::network::tcp::TcpCapability;
use rs_matter_transport::network::{
    Address, ChainedNetwork, NetworkError, NetworkMulticast, NetworkReceive, NetworkSend, NoNetwork,
};
use rs_matter_transport::MatterBuffers;
use rs_matter_utils::futures::{select, select_slice, Coalesce, Either};
use rs_matter_utils::init::{init, Init};
use rs_matter_utils::storage::Vec;
use rs_matter_utils::sync::blocking::{self, CellMutex};
use rs_matter_utils::sync::{IfMutex, MaybeSend};
use rs_matter_utils::timers::{Duration, Timer};

use crate::bump::Bump;
use crate::mdns::{Mdns, MAX_NETIF_IPV6_ADDRS};
use crate::net::{NetSocket, NetStack, NetTcp, NetTcpStack};
use crate::network::{Embedding, StackNetwork};

#[cfg(feature = "alloc")]
extern crate alloc;

// This mod MUST go first, so that the others see its macros.
pub(crate) mod fmt;

pub mod any;
pub mod ble;
pub mod bump;
pub mod eth;
pub mod mdns;
pub mod net;
pub mod network;
pub mod tcp;
pub mod wireless;

cfg_if! {
    if #[cfg(feature = "max-subscriptions-64")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 64;
    } else if #[cfg(feature = "max-subscriptions-32")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 32;
    } else if #[cfg(feature = "max-subscriptions-16")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 16;
    } else if #[cfg(feature = "max-subscriptions-8")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 8;
    } else if #[cfg(feature = "max-subscriptions-7")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 7;
    } else if #[cfg(feature = "max-subscriptions-6")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 6;
    } else if #[cfg(feature = "max-subscriptions-5")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 5;
    } else if #[cfg(feature = "max-subscriptions-4")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 4;
    } else if #[cfg(feature = "max-subscriptions-3")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 3;
    } else if #[cfg(feature = "max-subscriptions-2")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 2;
    } else if #[cfg(feature = "max-subscriptions-1")] {
        /// Max number of subscriptions
        const MAX_SUBSCRIPTIONS: usize = 1;
    } else {
        /// Max number of subscriptions: 3 per fabric, the minimum of the spec
        const MAX_SUBSCRIPTIONS: usize = rs_matter_im::subscriptions::DEFAULT_MAX_SUBSCRIPTIONS;
    }
}

cfg_if! {
    if #[cfg(feature = "events-ringbuf-size-2048")] {
        /// Events ringbuf size
        const EVENTS_RINGBUF_SIZE: usize = 2048;
    } else if #[cfg(feature = "events-ringbuf-size-1024")] {
        /// Events ringbuf size
        const EVENTS_RINGBUF_SIZE: usize = 1024;
    } else if #[cfg(feature = "events-ringbuf-size-512")] {
        /// Events ringbuf size
        const EVENTS_RINGBUF_SIZE: usize = 512;
    } else if #[cfg(feature = "events-ringbuf-size-256")] {
        /// Events ringbuf size
        const EVENTS_RINGBUF_SIZE: usize = 256;
    } else if #[cfg(feature = "events-ringbuf-size-128")] {
        /// Events ringbuf size
        const EVENTS_RINGBUF_SIZE: usize = 128;
    } else if #[cfg(feature = "events-ringbuf-size-64")] {
        /// Events ringbuf size
        const EVENTS_RINGBUF_SIZE: usize = 64;
    } else if #[cfg(feature = "events-ringbuf-size-0")] {
        /// Events ringbuf size
        const EVENTS_RINGBUF_SIZE: usize = 0;
    } else {
        /// Events ringbuf size
        const EVENTS_RINGBUF_SIZE: usize = 256;
    }
}

cfg_if! {
    if #[cfg(feature = "max-im-buffers-64")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 64;
    } else if #[cfg(feature = "max-im-buffers-32")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 32;
    } else if #[cfg(feature = "max-im-buffers-16")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 16;
    } else if #[cfg(feature = "max-im-buffers-10")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 10;
    } else if #[cfg(feature = "max-im-buffers-9")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 9;
    } else if #[cfg(feature = "max-im-buffers-8")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 8;
    } else if #[cfg(feature = "max-im-buffers-7")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 7;
    } else if #[cfg(feature = "max-im-buffers-6")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 6;
    } else if #[cfg(feature = "max-im-buffers-5")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 5;
    } else if #[cfg(feature = "max-im-buffers-4")] {
        /// Max number of IM buffers
        const MAX_IM_BUFFERS: usize = 4;
    } else {
        /// Max number of IM buffers: a TX and an RX one for each responder, and one
        /// for the subscription reports
        const MAX_IM_BUFFERS: usize = 2 * MAX_RESPONDERS + 1;
    }
}

cfg_if! {
    if #[cfg(feature = "max-large-im-buffers-16")] {
        /// Max number of large IM buffers
        const MAX_LARGE_IM_BUFFERS: usize = 16;
    } else if #[cfg(feature = "max-large-im-buffers-8")] {
        /// Max number of large IM buffers
        const MAX_LARGE_IM_BUFFERS: usize = 8;
    } else if #[cfg(feature = "max-large-im-buffers-4")] {
        /// Max number of large IM buffers
        const MAX_LARGE_IM_BUFFERS: usize = 4;
    } else if #[cfg(feature = "max-large-im-buffers-3")] {
        /// Max number of large IM buffers
        const MAX_LARGE_IM_BUFFERS: usize = 3;
    } else if #[cfg(feature = "max-large-im-buffers-2")] {
        /// Max number of large IM buffers
        const MAX_LARGE_IM_BUFFERS: usize = 2;
    } else if #[cfg(feature = "max-large-im-buffers-1")] {
        /// Max number of large IM buffers
        const MAX_LARGE_IM_BUFFERS: usize = 1;
    } else {
        /// Max number of large IM buffers
        const MAX_LARGE_IM_BUFFERS: usize = rs_matter_transport::DEFAULT_LARGE_BUFFER_POOL_SIZE;
    }
}

cfg_if! {
    if #[cfg(feature = "max-responders-32")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 32;
    } else if #[cfg(feature = "max-responders-16")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 16;
    } else if #[cfg(feature = "max-responders-8")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 8;
    } else if #[cfg(feature = "max-responders-7")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 7;
    } else if #[cfg(feature = "max-responders-6")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 6;
    } else if #[cfg(feature = "max-responders-5")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 5;
    } else if #[cfg(feature = "max-responders-4")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 4;
    } else if #[cfg(feature = "max-responders-3")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 3;
    } else if #[cfg(feature = "max-responders-2")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 2;
    } else if #[cfg(feature = "max-responders-1")] {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 1;
    } else {
        /// Max number of concurrent responders
        const MAX_RESPONDERS: usize = 4;
    }
}

const MAX_BUSY_RESPONDERS: usize = 2;

/// The IM buffers of `MatterStack`: the UDP-sized ones and, with a `large-buffers-*`
/// feature, the large ones
type StackBuffers = MatterBuffers<MAX_IM_BUFFERS, MAX_LARGE_IM_BUFFERS>;

/// The `InteractionModel` specialization run by `MatterStack`.
///
/// `R` handles the `ReportData` of the subscriptions this node makes as a client
/// (`Options::reports`); `()`, the default, is the accessory role: inbound
/// `ReportData` is disowned.
pub type MatterStackInteractionModel<'a, C, H, K, R = ()> =
    InteractionModel<'a, C, StackBuffers, H, K, R, MAX_SUBSCRIPTIONS, EVENTS_RINGBUF_SIZE>;

/// The `InteractionModelState` specialization owned by `MatterStack`: the
/// subscriptions table and the events queue.
pub type MatterStackInteractionModelState =
    InteractionModelState<MAX_SUBSCRIPTIONS, EVENTS_RINGBUF_SIZE>;

/// The `MatterStack` struct is the main entry point for the Matter stack.
///
/// It wraps the actual `rs-matter` Matter instance and provides a simplified API for running the stack.
///
/// It runs over Ethernet, Wifi or Thread, as the `run_*` method called says. `S` is the
/// network of the stack (see `StackNetwork`): a networks store, such as `EthNetwork`,
/// `WifiNetworks`, `ThreadNetworks`, or `AnyNetworks` for a node that picks its network at
/// runtime, or a type of a platform crate that pairs a store with the memory of its
/// drivers. `E` is optional user data embedded in the stack.
pub struct MatterStack<'a, const B: usize, S, E = ()>
where
    S: StackNetwork,
{
    matter: Matter<'a>,
    buffers: StackBuffers,
    /// The interaction-model state: subscriptions table and events queue.
    state: MatterStackInteractionModelState,
    bump: Bump<B>,
    run_lock: IfMutex<()>,
    /// Whether the Interaction Model state (events watermark, persisted
    /// subscriptions) and the cluster handlers (the networks store among them)
    /// have already been re-hydrated from the KV store.
    ///
    /// `InteractionModel::startup` cannot be driven from `MatterStack::startup`,
    /// because it has to run on the very Interaction Model instance that is then
    /// run: a resumed subscription borrows that instance's IM buffers, and
    /// constructing an `InteractionModel` clears the subscriptions table. So the
    /// stack hydrates from `run_im` instead.
    ///
    /// The stack however builds one Interaction Model *per phase* (BLE
    /// commissioning, then operational), and only the first one may hydrate:
    /// re-loading the networks store on the phase switch would drop the
    /// credentials that non-concurrent commissioning has in memory but - with the
    /// failsafe still armed - not yet persisted.
    im_hydrated: CellMutex<bool>,
    /// The outcome of the last scan / connect of the operational network.
    net_state: blocking::Mutex<NetCtlState>,
    /// The networks store of the operational network interface.
    ///
    /// The run methods hold it locked throughout and lend it, as `&mut`, to the Network
    /// Commissioning handler of each phase, so that the handler is its only
    /// user meanwhile.
    networks: IfMutex<S::Store>,
    /// The memory the drivers of the platform need.
    context: S::Context,
    embedding: E,
}

impl<'a, const B: usize, NW, E> MatterStack<'a, B, NW, E>
where
    NW: StackNetwork,
    E: Embedding,
{
    /// Return the user-owned system handler for the root endpoint (Endpoint 0).
    ///
    /// The returned chain services every root endpoint system cluster except the
    /// operational network ones (Network Commissioning, the network-type diagnostics
    /// cluster, General Diagnostics and General Commissioning), which the stack
    /// chains on top of the user handler by itself, per network type and - with
    /// non-concurrent commissioning - per commissioning phase.
    ///
    /// Chain the returned handler (wrapped in `Async`) with the application
    /// clusters, and with any additional root endpoint clusters, and pass the
    /// result as the `handler` argument of the `run*` methods.
    ///
    /// # Arguments
    /// - `matter` - the `Matter` instance the clusters serve (see `matter()`)
    /// - `sw_diag` - the `SwDiag` implementation (pass `&()` for the no-op default)
    /// - `rand` - a random number generator
    pub fn root_handler<'r>(
        matter: &'r Matter<'r>,
        sw_diag: &'r dyn SwDiag,
        rand: impl Rng,
    ) -> RootHandler<'r> {
        rs_matter_dm::endpoints::root_handler(matter, sw_diag, rand)
    }

    /// Create a new `MatterStack` instance, which listens on the default Matter port.
    #[allow(clippy::large_stack_frames)]
    #[inline(always)]
    pub const fn new(
        dev_det: &'a BasicInfoConfig,
        dev_comm: DevCommData<'a>,
        dev_att: &'a dyn DeviceAttestation,
    ) -> Self {
        Self::new_with_port(dev_det, dev_comm, dev_att, MATTER_PORT)
    }

    /// Create a new `MatterStack` instance, which listens on the given port.
    #[allow(clippy::large_stack_frames)]
    #[inline(always)]
    pub const fn new_with_port(
        dev_det: &'a BasicInfoConfig,
        dev_comm: DevCommData<'a>,
        dev_att: &'a dyn DeviceAttestation,
        port: u16,
    ) -> Self {
        Self {
            matter: Matter::new(dev_det, dev_comm, dev_att, port),
            buffers: MatterBuffers::new(),
            state: MatterStackInteractionModelState::new(),
            bump: Bump::new(),
            run_lock: IfMutex::new(()),
            im_hydrated: CellMutex::new(false),
            net_state: NetCtlState::new_with_mutex(),
            networks: IfMutex::new(NW::Store::INIT),
            context: NW::Context::INIT,
            embedding: E::INIT,
        }
    }

    /// Return an in-place initializer for a `MatterStack` instance, which listens on the
    /// default Matter port.
    #[allow(clippy::large_stack_frames)]
    pub fn init(
        dev_det: &'a BasicInfoConfig,
        dev_comm: DevCommData<'a>,
        dev_att: &'a dyn DeviceAttestation,
    ) -> impl Init<Self> {
        Self::init_with_port(dev_det, dev_comm, dev_att, MATTER_PORT)
    }

    /// Return an in-place initializer for a `MatterStack` instance, which listens on the
    /// given port.
    #[allow(clippy::large_stack_frames)]
    pub fn init_with_port(
        dev_det: &'a BasicInfoConfig,
        dev_comm: DevCommData<'a>,
        dev_att: &'a dyn DeviceAttestation,
        port: u16,
    ) -> impl Init<Self> {
        init!(Self {
            matter <- Matter::init(
                dev_det,
                dev_comm,
                dev_att,
                port,
            ),
            buffers <- MatterBuffers::init(),
            state <- MatterStackInteractionModelState::init(),
            bump <- Bump::init(),
            run_lock <- IfMutex::init(()),
            im_hydrated: CellMutex::new(false),
            net_state <- NetCtlState::init_with_mutex(),
            networks <- IfMutex::init(NW::Store::init()),
            context <- NW::Context::init(),
            embedding <- E::init(),
        })
    }

    /// A utility method to replace the initial Device Attestation Data Fetcher with another one.
    ///
    /// Reasoning and use-cases explained in the documentation of `replace_mdns`.
    pub fn replace_dev_att(&mut self, dev_att: &'a dyn DeviceAttestation) {
        self.matter.replace_dev_att(dev_att);
    }

    /// Get a reference to the `Matter` instance.
    pub const fn matter(&self) -> &Matter<'a> {
        &self.matter
    }

    /// Get a reference to the memory the drivers of the platform need.
    pub const fn context(&self) -> &NW::Context {
        &self.context
    }

    /// Get a mutable reference to the memory the drivers of the platform need, e.g. to set
    /// it up before the stack is shared.
    pub fn context_mut(&mut self) -> &mut NW::Context {
        &mut self.context
    }

    /// Get a reference to the user data embedded in the stack.
    pub const fn embedding(&self) -> &E {
        &self.embedding
    }

    /// Get a mutable reference to the user data embedded in the stack, e.g. to set it up
    /// before the stack is shared.
    pub fn embedding_mut(&mut self) -> &mut E {
        &mut self.embedding
    }

    /// Call `f` with the networks store, waiting while a run method holds it.
    ///
    /// Useful before the stack runs, e.g. to tell an `AnyNetworks` store which network
    /// it is for.
    pub async fn networks<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut NW::Store) -> R,
    {
        f(&mut *self.networks.lock().await)
    }

    /// Reset the Matter instance to the factory defaults by removing all fabrics and basic info settings
    ///
    /// `handler` is the same data model handler that is passed to the run method: the
    /// Interaction Model broadcasts a `FactoryReset` lifecycle op to it, so
    /// cluster handlers owning persisted state of their own can drop it too.
    pub async fn reset<C, H, K>(&self, crypto: C, handler: H, store: K) -> Result<(), DmError>
    where
        C: Crypto,
        H: DataModel,
        K: KvBlobStore + MaybeSend,
    {
        let kv = self.matter.kv(store);

        self.matter.factory_reset(&kv)?;

        // The stack's Network Commissioning handler is not part of `handler`,
        // so the `FactoryReset` broadcast below does not reach its networks
        // store (the commissioned Wifi/Thread credentials): reset it here.
        remove_networks(&mut *self.networks.lock().await, NETWORKS_KEY, &kv)?;

        // Reset the events counter so we don't carry a stale watermark across a
        // factory reset (Matter Core spec R1.5.1, §7.14.1.1).
        self.im(crypto, handler, &kv, ()).factory_reset().await
    }

    /// Run the startup sequence of the stack: re-hydrate the persisted state and
    /// open the basic communication window if the device is not commissioned yet.
    ///
    /// This is the `Matter`-level half of the startup (fabrics, basic info, RTC,
    /// sessions). The Interaction Model half - the events watermark, the networks
    /// store and the persisted subscriptions - is re-hydrated by the run method, because
    /// `InteractionModel::startup` has to run on the very Interaction Model
    /// instance that is then run: a resumed subscription borrows that instance's
    /// IM buffers, and constructing an `InteractionModel` clears the
    /// subscriptions table.
    pub async fn startup<C, K>(&self, crypto: C, store: K) -> Result<(), RunError>
    where
        C: Crypto,
        K: KvBlobStore + MaybeSend,
    {
        let kv = self.matter.kv(store);

        self.matter.startup(&kv).map_err(|err| {
            error!("Loading the persisted state failed: {:?}", err);
            RunError::from(err)
        })?;

        if !self.matter().has_fabrics() {
            info!("Device is not commissioned yet, opening commissioning window...");

            self.open_basic_comm_window(crypto, &DummyAttrNotifier)
                .map_err(|err| {
                    error!("Opening the commissioning window failed: {:?}", err);
                    err.convert(RunErrorCode::Failed)
                })?;
        } else {
            info!("Device is already commissioned");
        }

        Ok(())
    }

    /// Create a new shared `KvBlobStore` instance, which is used to read and write blobs from the storage.
    ///
    /// The user needs to provide a `KvBlobStore` implementation, which is used to actually read and write the blobs from the storage.
    ///
    /// # Arguments
    /// - `store` - the raw [`KvBlobStore`] implementation to wrap
    pub fn kv<'s, S: KvBlobStore + MaybeSend + 's>(
        &'s self,
        store: S,
    ) -> impl KvBlobStoreAccess + 's {
        self.matter().kv(store)
    }

    /// Open the basic communication window, which allows commissioning tools to discover and commission the device.
    ///
    /// The QR code and the pairing code are logged too. If that fails, e.g. because the
    /// running transport uses the buffer for it, the window is still open.
    ///
    /// # Arguments
    /// - `crypto` - a user-provided crypto implementation, necessary for the secure sessions establishment that happens in the basic communication window
    /// - `notify` - a user-provided `AttrChangeNotifier`; typically, `Data Model::change_notify`; used to notify the Matter instance about changes in the state of the clusters' attributes, so that it can notify commissioning tools about them
    pub fn open_basic_comm_window<C>(
        &self,
        crypto: C,
        notify: &dyn AttrChangeNotifier,
    ) -> Result<(), CommWindowError>
    where
        C: Crypto,
    {
        self.matter()
            .open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, crypto, notify)?;

        let disc_caps = self.discovery_capabilities();

        if let Err(err) = self
            .matter()
            .print_standard_qr_text(disc_caps)
            .and_then(|_| {
                self.matter()
                    .print_standard_qr_code(QrTextType::Unicode, disc_caps)
            })
        {
            warn!("The QR code cannot be printed: {:?}", err);
        }

        Ok(())
    }

    /// The ways a commissioner can discover the device: over BLE on Wifi and Thread, over
    /// the IP network on Ethernet, and both if the networks store does not tell.
    fn discovery_capabilities(&self) -> DiscoveryCapabilities {
        let net_type = self
            .networks
            .try_lock()
            .ok()
            .and_then(|networks| networks.net_type());

        match net_type {
            Some(NetworkType::Ethernet) => DiscoveryCapabilities::IP,
            Some(NetworkType::Wifi | NetworkType::Thread) => DiscoveryCapabilities::BLE,
            None => DiscoveryCapabilities::BLE | DiscoveryCapabilities::IP,
        }
    }

    /// Run operational UDP and, when enabled by the driver, the TCP listener.
    /// It calls `run_transport_net`.
    ///
    /// #Arguments
    /// - `crypto` - a user-provided crypto implementation, necessary for the secure sessions establishment that happens in the operational network
    /// - `net_stack` - a user-provided network stack
    /// - `net_interface` - the index of the network interface for joining multicast groups
    /// - `until` - the method will return once this future becomes ready
    /// - `comm` - a tuple of additional and optional `NetworkReceive` and `NetworkSend` transport implementations
    ///   (useful when a second transport needs to run in parallel with the operational Matter transport,
    ///   i.e. when using concurrent commissisoning)
    async fn run_oper_net<C, U, X, R, S>(
        &self,
        crypto: &C,
        net_stack: &U,
        net_interface: u32,
        until: X,
        comm: Option<(R, S)>,
    ) -> Result<(), RunError>
    where
        C: Crypto,
        U: NetStack,
        X: Future<Output = Result<(), RunError>> + MaybeSend,
        R: NetworkReceive,
        S: NetworkSend,
    {
        let mut until_task = pin!(until);
        let mut netw_task = pin!(self.run_oper_loop(crypto, net_stack, net_interface, comm));

        match select(&mut netw_task, &mut until_task).await {
            Either::First(result) => {
                result.map_err(|err| network_failed("The operational network", err))
            }
            Either::Second(result) => result,
        }
    }

    async fn run_oper_loop<C, U, R, S>(
        &self,
        crypto: &C,
        net_stack: &U,
        net_interface: u32,
        comm: Option<(R, S)>,
    ) -> Result<(), NetworkError>
    where
        C: Crypto,
        U: NetStack,
        R: NetworkReceive,
        S: NetworkSend,
    {
        let mut socket = net_stack
            .bind(
                SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::UNSPECIFIED,
                    self.matter().port(),
                    0,
                    net_interface,
                )),
                // rs-matter does not really use IPv4 multicast for Groups, so we can just use `Ipv4Addr::UNSPECIFIED` here.
                Ipv4Addr::UNSPECIFIED,
                net_interface,
            )
            .await?;

        let (udp_send, udp_recv, multicast) = socket.split();

        let tcp_stack = net_stack.tcp();
        let bound = self.bind_tcp(tcp_stack.as_ref(), net_interface).await;
        let tcp = bound.as_deref();

        let send = NetTcp::chain_send(tcp, udp_send);
        let recv = NetTcp::chain_recv(tcp, udp_recv);

        let is_oper = |a: &Address| a.is_udp() || a.is_tcp();
        let mut transport =
            pin!(self.run_transport_oper(crypto, send, recv, multicast, comm, is_oper));

        if let Some(tcp) = tcp {
            let mut tcp_runner = pin!(tcp.run());
            select(&mut transport, &mut tcp_runner).coalesce().await
        } else {
            transport.await
        }
    }

    async fn bind_tcp<'t, T: NetTcpStack>(
        &'t self,
        tcp_stack: Option<&'t T>,
        net_interface: u32,
    ) -> Option<impl core::ops::Deref<Target = T::Tcp<'t>> + 't> {
        let tcp_stack = tcp_stack?;
        let addr = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            self.matter().port(),
            0,
            net_interface,
        ));

        match tcp_stack.bind(addr).await {
            Ok(tcp) => {
                let max_message_size = tcp.max_message_size() as u32;
                let capability = if tcp_stack.supports_client() {
                    TcpCapability::ClientAndServer(max_message_size)
                } else {
                    TcpCapability::ServerOnly(max_message_size)
                };
                self.set_tcp_capability(capability);
                Some(scopeguard::guard(tcp, |_| {
                    self.set_tcp_capability(TcpCapability::None);
                }))
            }
            Err(_err) => {
                warn!(
                    "Failed to bind Matter-over-TCP listener ({:?}); continuing UDP-only",
                    _err
                );
                None
            }
        }
    }

    fn set_tcp_capability(&self, capability: TcpCapability) {
        self.matter().transport().set_tcp_capability(capability);
        self.matter().transport().notify_mdns_changed();
    }

    async fn run_transport_oper<C, S, R, M, CR, CS, F>(
        &self,
        crypto: &C,
        send: S,
        recv: R,
        multicast: M,
        mut comm: Option<(CR, CS)>,
        is_oper: F,
    ) -> Result<(), NetworkError>
    where
        C: Crypto,
        S: NetworkSend,
        R: NetworkReceive,
        M: NetworkMulticast,
        CR: NetworkReceive,
        CS: NetworkSend,
        F: Fn(&Address) -> bool + Copy + MaybeSend,
    {
        if let Some((comm_recv, comm_send)) = comm.as_mut() {
            info!("Running operational and commissioning networks");

            self.run_transport_net(
                crypto,
                ChainedNetwork::new(is_oper, send, comm_send),
                ChainedNetwork::new(is_oper, recv, comm_recv),
                ChainedNetwork::new(Address::is_udp, multicast, NoNetwork),
            )
            .await
        } else {
            info!("Running operational network");

            self.run_transport_net(crypto, send, recv, multicast).await
        }
    }

    /// This method runs the mDNS service.
    ///
    /// The netif instance is necessary, so that the loop can monitor the network and bring up/down
    /// the mDNS service when the netif goes up/down or changes its IP addresses.
    ///
    /// This is necessary because mDNS needs to know the current IP addresses and
    /// also needs to stop when the netif goes down.
    ///
    /// If the interfaces cannot be listed, the network counts as down, and they are listed
    /// again after a while. So this method never returns.
    ///
    /// # Arguments
    /// - `crypto` - a user-provided crypto implementation
    /// - `net_stack` - a user-provided network stack
    /// - `netif` - a user-provided `Netif` implementation
    /// - `mdns` - a user-provided mDNS implementation
    async fn run_oper_netif_mdns<C, U, I, M>(
        &self,
        crypto: &C,
        net_stack: &U,
        netif: &I,
        mdns: &mut M,
    ) -> Result<(), RunError>
    where
        C: Crypto,
        U: NetStack,
        I: NetifDiag + NetChangeNotif,
        M: Mdns,
    {
        #[derive(Clone, Debug, Eq, PartialEq, Hash)]
        #[cfg_attr(feature = "defmt", derive(defmt::Format))]
        struct NetifState {
            ipv6: Vec<Ipv6Addr, MAX_NETIF_IPV6_ADDRS>,
            ipv4: Ipv4Addr,
            mac: [u8; 8],
            operational: bool,
            netif_index: u32,
        }

        impl NetifState {
            pub const fn new() -> Self {
                Self {
                    ipv6: Vec::new(),
                    ipv4: Ipv4Addr::UNSPECIFIED,
                    mac: [0; 8],
                    operational: false,
                    netif_index: 0,
                }
            }

            /// Set the state to the one without a suitable interface.
            fn clear(&mut self) {
                self.operational = false;
                self.ipv6.clear();
                self.ipv4 = Ipv4Addr::UNSPECIFIED;
                self.mac = [0; 8];
            }
        }

        /// How suitable the interface is for Matter: `0` if it is not, else the higher the
        /// better. Virtual interfaces of a host are typically IPv4-only, and a Thread
        /// interface is IPv6-only.
        fn netif_rank(netif: &NetifInfo) -> u8 {
            let mut ipv6 = netif
                .ipv6_addrs
                .iter()
                .filter(|addr| !addr.is_unspecified() && !addr.is_loopback());

            if !netif.operational || ipv6.clone().next().is_none() {
                return 0;
            }

            let ipv4 = netif
                .ipv4_addrs
                .iter()
                .any(|addr| !addr.is_unspecified() && !addr.is_loopback());

            match (ipv4, ipv6.any(Ipv6Addr::is_unicast_link_local)) {
                (true, true) => 3,
                (true, false) => 2,
                (false, _) => 1,
            }
        }

        /// Load the first of the most suitable interfaces.
        ///
        /// Return `false` if the interfaces cannot be listed. The network is down then.
        fn load_netif_state<I>(net_diag: &I, state: &mut NetifState) -> bool
        where
            I: NetifDiag,
        {
            state.clear();

            let mut best_rank = 0;

            let result = net_diag.netifs(&mut |ni| {
                let rank = netif_rank(ni);

                if rank > best_rank {
                    best_rank = rank;

                    state.operational = true;
                    state.ipv6.clear();
                    for addr in ni.ipv6_addrs {
                        if addr.is_unspecified() || state.ipv6.contains(addr) {
                            continue;
                        }

                        if state.ipv6.push(*addr).is_err() {
                            warn!(
                                "Netif {} has more than {} IPv6 addresses; {} will not be advertised",
                                ni.name, MAX_NETIF_IPV6_ADDRS, addr
                            );
                            break;
                        }
                    }
                    state.ipv4 = ni
                        .ipv4_addrs
                        .first()
                        .copied()
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    state.mac = *ni.hw_addr;
                    state.netif_index = ni.netif_index;
                }

                Ok(())
            });

            if let Err(err) = result {
                warn!("The network interfaces cannot be listed: {:?}", err);

                state.clear();

                return false;
            }

            true
        }

        async fn wait_changed<I>(net_diag: &I, cur_state: &NetifState, new_state: &mut NetifState)
        where
            I: NetifDiag + NetChangeNotif,
        {
            loop {
                let loaded = load_netif_state(net_diag, new_state);

                if &*new_state != cur_state {
                    info!(
                        "Netif change detected.\n    Old: {:?}\n    New: {:?}",
                        cur_state, new_state
                    );
                    break;
                }

                if loaded {
                    trace!("No change");
                    net_diag.wait_changed().await;
                } else {
                    Timer::after(Duration::from_secs(5)).await;
                }
            }
        }

        let mut new_state = NetifState::new();
        load_netif_state(netif, &mut new_state);

        loop {
            let cur_state = new_state.clone();

            let mut netif_changed_task = pin!(wait_changed(netif, &cur_state, &mut new_state));

            let mut mdns_task = pin!(async {
                if cur_state.operational {
                    info!("Netif up: {:?}", cur_state);

                    info!("Running mDNS");

                    loop {
                        let _result = mdns
                            .run(
                                self.matter(),
                                crypto,
                                net_stack,
                                &cur_state.mac,
                                cur_state.ipv4,
                                &cur_state.ipv6,
                                cur_state.netif_index,
                            )
                            .await;

                        warn!("mDNS failed with {:?}, retrying in 5s...", _result);
                        Timer::after(Duration::from_secs(5)).await;
                    }
                } else {
                    info!("Netif down");
                    core::future::pending::<()>().await;
                }
            });

            select(&mut netif_changed_task, &mut mdns_task).await;
        }
    }

    #[inline(always)]
    fn im<C, H, K, R>(
        &self,
        crypto: C,
        handler: H,
        kv: K,
        reports: R,
    ) -> MatterStackInteractionModel<'_, C, H, K, R>
    where
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        R: ReportDataHandler,
    {
        MatterStackInteractionModel::new_with_reports(
            self.matter(),
            crypto,
            &self.buffers,
            handler,
            kv,
            reports,
            &self.state,
        )
    }

    async fn run_im<C, H, K, R>(
        &self,
        im: &MatterStackInteractionModel<'_, C, H, K, R>,
    ) -> Result<(), RunError>
    where
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        R: ReportDataHandler,
    {
        // TODO
        // Reset the Matter transport buffers and all sessions first
        // self.matter().reset_transport()?;

        self.startup_im(im).await?;

        let mut responder = pin!(self.run_responder(im));
        let mut im_job = pin!(im.run());

        select(&mut responder, &mut im_job).coalesce().await
    }

    async fn run_im_with_bump<C, H, K, R>(
        &self,
        im: &MatterStackInteractionModel<'_, C, H, K, R>,
    ) -> Result<(), RunError>
    where
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        R: ReportDataHandler,
    {
        // TODO
        // Reset the Matter transport buffers and all sessions first
        // self.matter().reset_transport()?;

        self.startup_im(im).await?;

        let mut responder = pin_alloc!(self.bump, self.run_responder_with_bump(im));
        let mut im_job = pin!(im.run());

        select(&mut responder, &mut im_job).coalesce().await
    }

    /// Re-hydrate the Interaction Model state (events watermark, persisted
    /// subscriptions) and deliver the `Startup` lifecycle op to the cluster
    /// handlers, which load the networks store among others - but only for the
    /// first Interaction Model instance that this stack runs (see `im_hydrated`).
    ///
    /// `BasicInformation::StartUp` is emitted by `InteractionModel::run` itself,
    /// once per process lifetime.
    async fn startup_im<C, H, K, R>(
        &self,
        im: &MatterStackInteractionModel<'_, C, H, K, R>,
    ) -> Result<(), RunError>
    where
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        R: ReportDataHandler,
    {
        if self
            .im_hydrated
            .lock(|hydrated| core::mem::replace(hydrated, true))
        {
            return Ok(());
        }

        im.startup().await.map_err(|err| {
            error!("The startup of the Interaction Model failed: {:?}", err);
            err.into()
        })
    }

    async fn run_responder<C, H, K, R>(
        &self,
        im: &MatterStackInteractionModel<'_, C, H, K, R>,
    ) -> Result<(), RunError>
    where
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        R: ReportDataHandler,
    {
        let responder = DefaultResponder::new(im);

        // Run the responder with up to MAX_RESPONDERS handlers (i.e. MAX_RESPONDERS exchanges can be handled simultenously)
        // Clients trying to open more exchanges than the ones currently running will get "I'm busy, please try again later"
        let running = pin!(responder.run::<MAX_RESPONDERS, MAX_BUSY_RESPONDERS>());
        running.await
    }

    async fn run_responder_with_bump<C, H, K, R>(
        &self,
        im: &MatterStackInteractionModel<'_, C, H, K, R>,
    ) -> Result<(), RunError>
    where
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        R: ReportDataHandler,
    {
        let responder = DefaultResponder::new(im);

        let mut actual = pin_alloc!(
            self.bump,
            self.run_one_responder_with_bump::<MAX_RESPONDERS, _>(responder.responder())
        );
        let mut busy = pin_alloc!(
            self.bump,
            self.run_one_responder_with_bump::<MAX_BUSY_RESPONDERS, _>(responder.busy_responder())
        );

        select(&mut actual, &mut busy).coalesce().await
    }

    /// Run a responder with Q handlers using the provided bump allocator.
    async fn run_one_responder_with_bump<const Q: usize, T>(
        &self,
        responder: &Responder<'_, T>,
    ) -> Result<(), RunError>
    where
        T: ExchangeHandler,
    {
        info!("{}: Creating {} handlers", responder.name(), Q);

        let mut handlers = Vec::<_, Q>::new();
        debug!(
            "{}: Handlers size: {}B",
            responder.name(),
            core::mem::size_of_val(&handlers)
        );

        for handler_id in 0..Q {
            unwrap!(handlers
                .push(pin_alloc!(self.bump, responder.handle(handler_id)))
                .map_err(|_| ())); // Cannot fail because the vector has size N
        }

        let handlers = pin!(handlers);
        let handlers = unsafe { handlers.map_unchecked_mut(|handlers| handlers.as_mut_slice()) };

        select_slice(handlers).await.0
    }

    fn run_transport_net<'t, C, S, R, M>(
        &'t self,
        crypto: &'t C,
        send: S,
        recv: R,
        multicast: M,
    ) -> impl Future<Output = Result<(), NetworkError>> + MaybeSend + 't
    where
        C: Crypto + 't,
        S: NetworkSend + 't,
        R: NetworkReceive + 't,
        M: NetworkMulticast + 't,
    {
        self.matter().run(crypto, send, recv, multicast)
    }

    /// Drop the sessions and the exchanges of an earlier run.
    pub(crate) fn reset_transport(&self) -> Result<(), RunError> {
        self.matter().reset_transport().map_err(|err| {
            error!("Resetting the transport failed: {:?}", err);
            err.convert(RunErrorCode::Failed).into()
        })
    }
}

/// The error for a run that ends because `what` failed with `err`, which is logged here,
/// as a [`RunError`] does not hold it.
pub(crate) fn network_failed(what: &str, err: NetworkError) -> RunError {
    error!("{} failed: {:?}", what, err);

    err.into()
}

/// The random number generator of `crypto` for the cluster handlers of a run.
pub(crate) fn weak_rand<C>(crypto: &C) -> Result<C::WeakRand<'_>, RunError>
where
    C: Crypto,
{
    crypto.weak_rand().map_err(|err| {
        error!("No random number generator: {:?}", err);
        err.convert(RunErrorCode::Failed).into()
    })
}

/// A trait representing a user task that needs access to the operational network interface
/// (Netif and net stack) to perform its work.
///
/// Note that the task would be started only when `rs-matter`
/// brings up the operational interface (eth, wifi or thread)
/// and if the interface goes down, the user task would be stopped.
/// Upon re-connection, the task would be started again.
pub trait UserTask: MaybeSend {
    /// Run the task with the given network stack and network interface
    ///
    /// If the task fails, the run method of the stack ends with its error, and with it the
    /// node. So return only an error that the node cannot go on with, and handle the others,
    /// e.g. by trying again. Log the cause first, as a [`RunError`] does not hold it.
    fn run<S, N>(
        &mut self,
        net_stack: S,
        netif: N,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif;
}

impl<T> UserTask for &mut T
where
    T: UserTask,
{
    fn run<S, N>(
        &mut self,
        net_stack: S,
        netif: N,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
    {
        (*self).run(net_stack, netif)
    }
}

impl UserTask for () {
    fn run<S, N>(
        &mut self,
        _net_stack: S,
        _netif: N,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
    {
        core::future::pending::<Result<(), RunError>>()
    }
}

/// The optional settings of the `run*` methods of the stack.
///
/// `()` selects the defaults, and any other `UserTask` selects the defaults with that
/// task. Use `Options` to set anything else.
pub trait RunOptions: MaybeSend {
    /// The General Diagnostics implementation.
    type GenDiag: GenDiag;
    /// The commissioning policy.
    type CommPolicy: CommPolicy;
    /// The user task.
    type UserTask: UserTask;
    /// The handler of the `ReportData` of the subscriptions this node makes as a client.
    type Reports: ReportDataHandler;

    /// Split into the individual settings.
    fn into_parts(
        self,
    ) -> (
        Self::GenDiag,
        Self::CommPolicy,
        Self::UserTask,
        Self::Reports,
    );
}

impl<T> RunOptions for T
where
    T: UserTask,
{
    type GenDiag = &'static ();
    type CommPolicy = bool;
    type UserTask = T;
    type Reports = ();

    fn into_parts(
        self,
    ) -> (
        Self::GenDiag,
        Self::CommPolicy,
        Self::UserTask,
        Self::Reports,
    ) {
        (&(), false, self, ())
    }
}

/// A builder of `RunOptions`.
///
/// What is not set stays at its default: the test event triggers are disabled,
/// the commissioning policy is the one of `bool`, there is no user task, and
/// `ReportData` is disowned (the accessory role).
///
/// ```ignore
/// stack.run(driver, crypto, handler, kv, Options::new().gen_diag(&my_gen_diag));
/// ```
pub struct Options<G, U, P = bool, R = ()> {
    gen_diag: G,
    comm_policy: P,
    user_task: U,
    reports: R,
}

impl Default for Options<&'static (), ()> {
    fn default() -> Self {
        Self::new()
    }
}

impl Options<&'static (), ()> {
    /// Create the options with everything at its default.
    pub const fn new() -> Self {
        Self {
            gen_diag: &(),
            comm_policy: false,
            user_task: (),
            reports: (),
        }
    }
}

impl<G, U, P, R> Options<G, U, P, R> {
    /// Set the General Diagnostics implementation.
    pub fn gen_diag<T>(self, gen_diag: T) -> Options<T, U, P, R>
    where
        T: GenDiag,
    {
        Options {
            gen_diag,
            comm_policy: self.comm_policy,
            user_task: self.user_task,
            reports: self.reports,
        }
    }

    /// Set the commissioning policy.
    ///
    /// Its `concurrent_connection_supported` is not used: the run method decides it.
    pub fn comm_policy<T>(self, comm_policy: T) -> Options<G, U, T, R>
    where
        T: CommPolicy,
    {
        Options {
            gen_diag: self.gen_diag,
            comm_policy,
            user_task: self.user_task,
            reports: self.reports,
        }
    }

    /// Set the user task.
    pub fn user_task<T>(self, user_task: T) -> Options<G, T, P, R>
    where
        T: UserTask,
    {
        Options {
            gen_diag: self.gen_diag,
            comm_policy: self.comm_policy,
            user_task,
            reports: self.reports,
        }
    }

    /// Set the handler of the `ReportData` of the subscriptions this node makes as a
    /// client (with the IM client, over an exchange it initiates): what a node that is
    /// also a controller of other nodes needs to hear their reports. Without one,
    /// inbound `ReportData` is disowned (the accessory role).
    pub fn reports<T>(self, reports: T) -> Options<G, U, P, T>
    where
        T: ReportDataHandler,
    {
        Options {
            gen_diag: self.gen_diag,
            comm_policy: self.comm_policy,
            user_task: self.user_task,
            reports,
        }
    }
}

impl<G, U, P, R> RunOptions for Options<G, U, P, R>
where
    G: GenDiag,
    U: UserTask,
    P: CommPolicy,
    R: ReportDataHandler,
{
    type GenDiag = G;
    type CommPolicy = P;
    type UserTask = U;
    type Reports = R;

    fn into_parts(
        self,
    ) -> (
        Self::GenDiag,
        Self::CommPolicy,
        Self::UserTask,
        Self::Reports,
    ) {
        (
            self.gen_diag,
            self.comm_policy,
            self.user_task,
            self.reports,
        )
    }
}

/// The commissioning policy of the user, with the concurrent connection support
/// that the run method decides.
pub(crate) struct StackCommPolicy<'a> {
    policy: &'a dyn CommPolicy,
    concurrent_connection: bool,
}

impl<'a> StackCommPolicy<'a> {
    pub(crate) const fn new(policy: &'a dyn CommPolicy, concurrent_connection: bool) -> Self {
        Self {
            policy,
            concurrent_connection,
        }
    }
}

impl CommPolicy for StackCommPolicy<'_> {
    fn concurrent_connection_supported(&self) -> bool {
        self.concurrent_connection
    }

    fn failsafe_expiry_len_secs(&self) -> u16 {
        self.policy.failsafe_expiry_len_secs()
    }

    fn failsafe_max_cml_secs(&self) -> u16 {
        self.policy.failsafe_max_cml_secs()
    }

    fn location_cap(&self) -> RegulatoryLocationTypeEnum {
        self.policy.location_cap()
    }

    fn remove_networks_on_last_fabric(&self) -> bool {
        self.policy.remove_networks_on_last_fabric()
    }

    fn open_comm_window_on_last_fabric(&self) -> bool {
        self.policy.open_comm_window_on_last_fabric()
    }
}

// The data model is not created yet, so we don't have to notify anything
pub(crate) struct DummyAttrNotifier;

impl AttrChangeNotifier for DummyAttrNotifier {
    fn notify_attr_changed(&self, _endpoint_id: EndptId, _cluster_id: ClusterId, _attr_id: AttrId) {
    }

    fn notify_cluster_changed(&self, _endpoint_id: EndptId, _cluster_id: ClusterId) {}

    fn notify_endpoint_changed(&self, _endpoint_id: EndptId) {}

    fn notify_all_changed(&self) {}
}
