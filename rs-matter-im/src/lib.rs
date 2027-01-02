/*
 *
 *    Copyright (c) 2022-2027 Project CHIP Authors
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

//! The Interaction Model as defined by the Matter Core spec: the interactions
//! (Read, Subscribe/Report, Write, Invoke, Timed) and their TLV-serde encoding
//! types, plus the engine - [`InteractionModel`] - that drives those
//! interactions against a data model.
//!
//! It also contains a requestor-side IM client ([`client`]) and a very simple
//! responder - [`busy`] - which always returns a busy status code to all
//! incoming IM requests.

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(async_fn_in_trait)]
#![allow(unknown_lints)]
#![allow(clippy::uninlined_format_args)]
// `cargo llvm-cov` sets `coverage_nightly` when it runs on a nightly toolchain;
// the test modules are then excluded from the coverage report
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

use core::future::Future;
use core::num::NonZeroU8;
use core::pin::pin;

use crate::access::NodeAccess as _;
use crate::acl::Accessor;
use crate::crypto::Crypto;
use crate::dm::AuxAclCheck as _;
use crate::dm::{
    AsyncHandler, AttrChangeNotifier, AttrDetails, Attribute, DataModel, DeviceLoad, DmError,
    DmErrorCode, EventEmitter, EventError, EventTLVWrite, HandlerContext, ImStats, LifecycleOp,
    MatchContextInstance, Metadata, RunError, EVENT_DATA_TAG,
};
use crate::events::{EventReader, Events, DEFAULT_MAX_EVENTS_BUF_SIZE};
use crate::interaction::{
    report_failed, request_failed, undecodable, unwritable, InteractionError, InteractionErrorCode,
};
use crate::invoker::HandlerInvoker;
use crate::persist::{KvBlobStoreAccess, PersistError};
use crate::sc::pase::CommWindowError;
use crate::sc::{ExchangeInitiator as _, ScErrorCode};
use crate::subscriptions::{
    icd_max_int_secs, subscription_max_int_secs, KeepAlive, ReportContext as SubscriptionReport,
    Subscriptions, SubscriptionsBuffers, DEFAULT_MAX_SUBSCRIPTIONS,
};
use crate::tlv::{
    get_root_node_struct, FromTLV, Nullable, TLVElement, TLVTag, TLVWrite, TlvError, TlvErrorCode,
    ToTLV,
};
use crate::transport::exchange::{Exchange, ExchangeId};
use crate::transport::{TransportError, TransportErrorCode, MAX_TX_UDP_PAYLOAD_SIZE};
use crate::utils::epoch::UtcTime;
use crate::utils::futures::{select, select3, Coalesce, Either};
use crate::utils::init::{init, Init};
use crate::utils::storage::pooled::ByteBuffers;
use crate::utils::storage::WriteBuf;
use crate::utils::sync::blocking::CellMutex;
use crate::utils::sync::{MaybeSend, MaybeSendSync};
use crate::utils::timers::{Instant, Timer};
use rs_matter_node::Transaction as _;

// The dependencies, under the names the code uses for them
use rs_matter_crypto as crypto;
use rs_matter_dm_core as dm;
use rs_matter_dm_core::persist;
#[cfg(feature = "groups")]
use rs_matter_node::groupcast;
use rs_matter_node::transport;
use rs_matter_node::{acl, Matter};
use rs_matter_node_core::basic_info;
use rs_matter_node_core::fabric;
use rs_matter_sc as sc;
use rs_matter_tlv as tlv;
use rs_matter_utils as utils;
use rs_matter_utils::error;

#[cfg(feature = "alloc")]
extern crate alloc;

// This mod MUST go first, so that the others see its macros.
pub(crate) mod fmt;

pub use expand::{expand_invoke, expand_read, expand_write};
pub use report::*;
pub use rs_matter_im_core as encoding;
pub use rs_matter_im_core::*;
pub use rs_matter_node::im::*;

mod access;
pub mod busy;
mod context;
pub mod events;
pub mod expand;
mod interaction;
pub mod invoker;
mod report;
pub mod subscriptions;

/// The ID of the General Diagnostics cluster, and of its `BootReason` event.
const GENERAL_DIAGNOSTICS_CLUSTER_ID: ClusterId = 0x0033;
const BOOT_REASON_EVENT_ID: EventId = 0x03;

/// The ID of the Basic Information cluster, and of its `StartUp` and `ShutDown` events.
const BASIC_INFORMATION_CLUSTER_ID: ClusterId = 0x0028;
const START_UP_EVENT_ID: EventId = 0x00;
const SHUT_DOWN_EVENT_ID: EventId = 0x01;

/// An `ExchangeHandler` implementation capable of handling responder exchanges for the Interaction Model protocol.
/// The mutable, owned-together state a [`InteractionModel`] operates on: the
/// subscriptions table and the events queue.
///
/// Allocating these as a single value (rather than separate locals wired
/// up by hand at every call site) is the whole point: construct one
/// `InteractionModelState`, then hand a reference to it to [`InteractionModel::new`]. Each of
/// the pieces keeps its own lock internally (the proven multi-lock model);
/// folding them behind a single mutex is a possible later refinement.
///
/// `NS`/`NE` bound the subscription table and the event-buffer size and default
/// to [`DEFAULT_MAX_SUBSCRIPTIONS`] / [`DEFAULT_MAX_EVENTS_BUF_SIZE`].
pub struct InteractionModelState<
    const NS: usize = DEFAULT_MAX_SUBSCRIPTIONS,
    const NE: usize = DEFAULT_MAX_EVENTS_BUF_SIZE,
> {
    subscriptions: Subscriptions<NS>,
    events: Events<NE>,
    boot_emitted: CellMutex<bool>,
}

impl<const NS: usize, const NE: usize> Default for InteractionModelState<NS, NE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const NS: usize, const NE: usize> InteractionModelState<NS, NE> {
    /// Create a new state instance.
    pub const fn new() -> Self {
        Self {
            subscriptions: Subscriptions::new(),
            events: Events::new(),
            boot_emitted: CellMutex::new(false),
        }
    }

    /// Return an in-place initializer for the state (for large `NE`, to
    /// avoid a big temporary on the stack).
    pub fn init() -> impl Init<Self> {
        init!(Self {
            subscriptions <- Subscriptions::init(),
            events <- Events::init(),
            boot_emitted: CellMutex::new(false),
        })
    }

    /// Suppress the boot events - `GeneralDiagnostics::BootReason` and
    /// `BasicInformation::StartUp` - that [`InteractionModel::run`] would
    /// otherwise emit when it first starts.
    ///
    /// Call before `run` when starting the stack does *not* correspond to a
    /// device boot - e.g. a warm restart of the Matter stack within a running
    /// process, or a test fixture that needs a deterministic events queue.
    pub fn suppress_start_up_event(&self) {
        self.boot_emitted.lock(|flag| *flag = true);
    }

    /// Reset this state's persisted contents to factory defaults - the
    /// events-queue epoch and (if compiled in) the persisted subscriptions -
    /// removing them from `kv` using the scratch buffer provided by `kv`.
    ///
    /// Driven by [`InteractionModel::factory_reset`].
    fn reset_persist<K>(&self, kv: K) -> Result<(), PersistError>
    where
        K: KvBlobStoreAccess,
    {
        // The KV ops are sync, so do them all inside a single `access` closure.
        kv.access(|store, buf| {
            // The event-number epoch.
            let events = self.events.reset_persist(&mut *store, buf);

            // Every persisted subscription record.
            #[cfg(feature = "persistent-subscriptions")]
            let subscriptions = self.subscriptions.reset_persist(&mut *store, buf);
            #[cfg(not(feature = "persistent-subscriptions"))]
            let subscriptions = Ok(());

            events.and(subscriptions)
        })
    }

    /// Re-hydrate this state's persisted contents - the events-queue epoch, so
    /// event numbers are not reused across reboots - using the scratch buffer
    /// provided by `kv`; `utc_us` replaces an epoch that cannot be loaded.
    ///
    /// Driven by [`InteractionModel::startup`].
    fn load_persist<K>(&self, kv: K, utc_us: u64) -> Result<(), PersistError>
    where
        K: KvBlobStoreAccess,
    {
        kv.access(|store, buf| self.events.load_persist(store, buf, utc_us))
    }

    /// The subscriptions table.
    pub const fn subscriptions(&self) -> &Subscriptions<NS> {
        &self.subscriptions
    }

    /// The events queue.
    pub const fn events(&self) -> &Events<NE> {
        &self.events
    }
}

/// The implementation needs a `DataModel` instance to interact with the underlying clusters of the data model.
pub struct InteractionModel<
    'a,
    C,
    B,
    T,
    K,
    R = (),
    const NS: usize = DEFAULT_MAX_SUBSCRIPTIONS,
    const NE: usize = DEFAULT_MAX_EVENTS_BUF_SIZE,
> where
    B: ByteBuffers,
{
    matter: &'a Matter<'a>,
    crypto: C,
    buffers: &'a B,
    kv: K,
    subscriptions_buffers: SubscriptionsBuffers<'a, NS>,
    state: &'a InteractionModelState<NS, NE>,
    handler: T,
    /// The controller-side `ReportData` consumer. Defaults to `()`, which
    /// disowns every inbound report (the accessory role). A controller injects a
    /// real one via [`InteractionModel::new_with_reports`].
    report_handler: R,
}

impl<'a, C, B, T, K, const NS: usize, const NE: usize> InteractionModel<'a, C, B, T, K, (), NS, NE>
where
    C: Crypto,
    B: ByteBuffers,
    T: DataModel,
    K: KvBlobStoreAccess,
{
    /// Create the data model.
    ///
    /// # Arguments
    /// - `matter` - a reference to the `Matter` instance
    /// - `buffers` - a reference to an implementation of `ByteBuffers` which is used for allocating RX and TX buffers on the fly, when necessary
    /// - `handler` - an instance of type `T` which implements the `DataModel` trait. This instance is used for interacting with the underlying
    ///   clusters of the data model. Note that the expectations is for the user to provide a handler that handles the Matter system clusters
    ///   as well (Endpoint 0), possibly by decorating her own clusters with the `rs_matter::dm::root_endpoint::with_` methods.
    ///   The Network Commissioning cluster handlers among them own the networks stores, and drive
    ///   the operational wireless connections from their `run`.
    /// - `kv` - an instance of type `K` which implements the `KvBlobStoreAccess` trait
    ///   (obtain one via [`Matter::kv`]). This instance is used for interacting with the key-value blob store.
    /// - `state` - a reference to the [`InteractionModelState`] holding the subscriptions table and the
    ///   events queue.
    #[inline(always)]
    pub fn new(
        matter: &'a Matter<'a>,
        crypto: C,
        buffers: &'a B,
        handler: T,
        kv: K,
        state: &'a InteractionModelState<NS, NE>,
    ) -> Self {
        Self::new_with_reports(matter, crypto, buffers, handler, kv, (), state)
    }
}

impl<'a, C, B, T, K, R, const NS: usize, const NE: usize>
    InteractionModel<'a, C, B, T, K, R, NS, NE>
where
    C: Crypto,
    B: ByteBuffers,
    T: DataModel,
    K: KvBlobStoreAccess,
    R: ReportDataHandler,
{
    /// Create the data model with a [`ReportDataHandler`] `report_handler` —
    /// the controller / subscriber role.
    ///
    /// This is [`InteractionModel::new`] plus a report consumer:
    /// after this node establishes subscriptions (via the IM client), the
    /// publishers push `ReportData` on fresh inbound exchanges, which the
    /// `InteractionModel` routes to `report_handler`. The default
    /// (`new`) constructor leaves the report handler as `()`,
    /// which disowns every report — correct for a pure accessory.
    ///
    /// # Arguments
    /// Same as [`InteractionModel::new`], plus:
    /// - `report_handler` - an instance of type `R` implementing
    ///   [`ReportDataHandler`], invoked once per received `ReportData` chunk.
    #[inline(always)]
    pub fn new_with_reports(
        matter: &'a Matter<'a>,
        crypto: C,
        buffers: &'a B,
        handler: T,
        kv: K,
        report_handler: R,
        state: &'a InteractionModelState<NS, NE>,
    ) -> Self {
        state.subscriptions.clear();

        Self {
            matter,
            crypto,
            buffers,
            kv,
            subscriptions_buffers: SubscriptionsBuffers::new(),
            state,
            handler,
            report_handler,
        }
    }

    /// Get a reference to the `Matter` instance this data model is associated with.
    pub const fn matter(&self) -> &'a Matter<'a> {
        self.matter
    }

    pub const fn crypto(&self) -> &C {
        &self.crypto
    }

    /// Open the basic commissioning window.
    ///
    /// Equivalent to [`Matter::open_basic_comm_window`] but additionally
    /// bumps the data version of the `AdministratorCommissioning`
    /// cluster on the root endpoint and routes the change to
    /// subscribers — both happen automatically because this `InteractionModel`
    /// is itself the [`AttrChangeNotifier`] passed down.
    ///
    /// Prefer this entry point over the `Matter` one for any code path
    /// that has a `InteractionModel` available; `Matter::open_basic_comm_window`
    /// is the building block we delegate to and does not bump dataver
    /// (see its docs).
    pub fn open_basic_comm_window(&self, timeout_secs: u16) -> Result<(), CommWindowError> {
        self.matter
            .open_basic_comm_window(timeout_secs, &self.crypto, self)
    }

    /// Close the active commissioning window.
    ///
    /// Equivalent to [`Matter::close_comm_window`] but additionally
    /// bumps the `AdministratorCommissioning` dataver and routes
    /// subscribers via this `InteractionModel`'s [`AttrChangeNotifier`]. See
    /// `open_basic_comm_window` for the rationale.
    pub fn close_comm_window(&self) -> bool {
        self.matter.close_comm_window(self)
    }

    /// Bump `BasicInformation::ConfigurationVersion` by one, persist
    /// the new value, and notify subscribers (which also bumps the
    /// `BasicInformation` cluster's dataver via this `InteractionModel`'s
    /// [`AttrChangeNotifier`]).
    ///
    /// Per Matter Core Spec, callers MUST invoke this
    /// whenever the node's exposed fixed-quality surface changes —
    /// typically after a firmware update that adds or removes
    /// functionality, after an internal reconfiguration that changes
    /// any `F`-quality attribute (Descriptor::ServerList,
    /// PartsList, …), or (for bridges) after a bridged node is added
    /// or removed. It is not invoked automatically by `rs-matter`
    /// because the library has no way to know about an application's
    /// reconfiguration events.
    ///
    /// Returns the new `ConfigurationVersion` value.
    pub fn bump_configuration_version(&self) -> Result<u32, PersistError> {
        // Delegate to `Matter::bump_configuration_version` for the
        // in-memory bump + persist; pass `self` as the
        // `AttrChangeNotifier` so the cluster's `Dataver` is bumped
        // too (the `Matter`-level call by itself only routes
        // subscribers and persists).
        self.matter.bump_configuration_version(&self.kv, self)
    }

    /// Bring the Data Model to its operational state after a reboot.
    ///
    /// Call once, after constructing the `InteractionModel` and before running
    /// it or serving exchanges. In order:
    /// - Re-hydrates the [`InteractionModelState`] - the events-queue epoch, so
    ///   event numbers are not reused across reboots;
    /// - Broadcasts [`LifecycleOp::Startup`] to every cluster handler in the
    ///   data model, so handlers with a persistence story of their own (which
    ///   the Interaction Model otherwise treats as opaque) - like the network
    ///   stores of the Network Commissioning handlers - can re-hydrate their
    ///   state from [`HandlerContext::kv`];
    /// - Replays any persisted subscriptions into the reporter's table (if the
    ///   `persistent-subscriptions` feature is enabled), so a subscriber that
    ///   had a subscription before this reboot keeps receiving reports instead
    ///   of having to notice the loss and re-subscribe.
    ///
    /// The `Matter`-level counterpart is [`Matter::startup`] - call that one
    /// first.
    pub async fn startup(&self) -> Result<(), DmError> {
        let utc_us = self.matter.with_state(|state| state.rtc.utc_time().any());

        self.state.load_persist(&self.kv, utc_us)?;

        // The ICD Management handlers publish the ICD advertisement on startup,
        // which the resumed subscriptions are checked against.
        self.broadcast_lifecycle(LifecycleOp::Startup)?;

        // Needs the events watermark loaded above.
        Ok(self.resume_subscriptions()?)
    }

    /// Factory-reset the Data Model persistable state.
    ///
    /// The counterpart of [`InteractionModel::startup`]. In order:
    /// - Resets the [`InteractionModelState`] persisted contents to factory
    ///   defaults - the events-queue epoch and (if compiled in) the persisted
    ///   subscriptions - removing them from the KV store;
    /// - Broadcasts [`LifecycleOp::FactoryReset`] to every cluster handler in
    ///   the data model, so handlers can reset their own state and remove their
    ///   persisted data from [`HandlerContext::kv`].
    ///
    /// Both steps run even if one fails, the first failure being returned.
    ///
    /// Call when the node is factory-reset, alongside the `Matter`-level
    /// counterpart, [`Matter::factory_reset`].
    pub async fn factory_reset(&self) -> Result<(), DmError> {
        let reset = self.state.reset_persist(&self.kv);
        let broadcast = self.broadcast_lifecycle(LifecycleOp::FactoryReset);

        reset?;

        broadcast
    }

    /// Emit the boot events, once per process lifetime: the
    /// `GeneralDiagnostics::BootReason` event, with the reason set by
    /// [`Matter::set_boot_reason`], then the `BasicInformation::StartUp` event.
    ///
    /// Matter Core spec: the node emits `StartUp` "upon completion of a boot
    /// or reboot process"; the closest stack-observable moment is the start of
    /// [`Self::run`], i.e. when the node becomes operational. The stack owns
    /// these (rather than a public emit API the application must remember to
    /// call) so every device is conformant by default. Event numbers stay
    /// monotonic across reboots via the events store's epoch persistence, so
    /// each boot's events are fresh, correctly-numbered ones.
    ///
    /// Failure to emit (e.g. events buffer exhaustion) is logged, not fatal:
    /// a missing diagnostic event must not take the node down.
    fn emit_boot_events_once(&self) {
        let emit = self
            .state
            .boot_emitted
            .lock(|flag| !core::mem::replace(flag, true));

        if emit {
            use crate::dm::ROOT_ENDPOINT_ID;

            // Failures are logged by `emit_u32_event`
            let _ = self.emit_u32_event(
                ROOT_ENDPOINT_ID,
                GENERAL_DIAGNOSTICS_CLUSTER_ID,
                BOOT_REASON_EVENT_ID,
                EventPriority::Critical,
                self.matter.boot_reason() as _,
            );
            let _ = self.emit_u32_event(
                ROOT_ENDPOINT_ID,
                BASIC_INFORMATION_CLUSTER_ID,
                START_UP_EVENT_ID,
                EventPriority::Critical,
                self.matter.dev_det().sw_ver,
            );
        }
    }

    /// Emit the `BasicInformation::ShutDown` event.
    ///
    /// Call right before an orderly shutdown or reboot of the node (applying
    /// a software update, a factory reset, a user-requested restart), then
    /// keep [`Self::run`] going briefly so that subscribers get it: it is the
    /// last event the node should record.
    pub fn emit_shut_down(&self) -> Result<(), EventError> {
        // The event has no fields
        self.emit_event(
            crate::dm::ROOT_ENDPOINT_ID,
            BASIC_INFORMATION_CLUSTER_ID,
            SHUT_DOWN_EVENT_ID,
            EventPriority::Critical,
            |mut tw| {
                tw.start_struct(&EVENT_DATA_TAG)?;
                tw.end_container()
            },
        )?;

        Ok(())
    }

    /// Run the Data Model instance.
    ///
    /// This drives the IM timeout checks, the data-model handler's own background
    /// job - which includes the operational connection managers of the Network
    /// Commissioning handlers - and the subscriptions reporting loop.
    // Not an `async fn`, so that the future is declared `MaybeSend`
    #[allow(clippy::manual_async_fn)]
    pub fn run<'r>(
        &'r self,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend + use<'r, 'a, C, B, T, K, R, NS, NE>
    {
        async move {
            self.emit_boot_events_once();

            let mut timeouts = pin!(self.run_timeout_checks());
            let mut handler = pin!(self.handler.run(self));
            let mut subs = pin!(self.process_subscriptions(self.matter));

            select3(&mut timeouts, &mut handler, &mut subs)
                .coalesce()
                .await
        }
    }

    /// Never returns.
    async fn run_timeout_checks(&self) -> Result<(), RunError> {
        loop {
            // Until the fail-safe or the commissioning window expires - or one of
            // them is armed / opened anew.
            let deadline = self.matter.with_state(|state| {
                match (
                    state.failsafe.expires_at(),
                    state.pase.comm_window_expires_at(),
                ) {
                    (Some(failsafe), Some(comm_window)) => failsafe.min(comm_window),
                    (failsafe, comm_window) => failsafe.or(comm_window).unwrap_or(Instant::MAX),
                }
            });

            select(
                self.matter.transport().wait_timeouts_changed(),
                Timer::at(deadline),
            )
            .await;

            self.check_timeouts(None);
        }
    }

    fn check_timeouts(&self, exch_id: Option<ExchangeId>) {
        let mut notify_mdns = || self.matter.transport().notify_comm_window_changed();
        let mut notify_change =
            |endpt_id, clust_id| self.notify_cluster_changed(endpt_id, clust_id);

        let expiry = self.matter.with_state(|state| {
            let expire_sess_id = exch_id.and_then(|exch_id| {
                state
                    .sessions
                    .get(exch_id.session_id())
                    .map(|sess| sess.id())
            });

            // Disarm the failsafe on timeout
            let expiry = state.failsafe.check_failsafe_timeout(
                state.fabrics,
                || {
                    state.sessions.remove_pase(expire_sess_id);
                },
                &self.kv,
                &mut notify_mdns,
                &mut notify_change,
            );

            // Close the commissioning window on timeout
            state
                .pase
                .check_comm_window_timeout(&mut notify_mdns, &mut notify_change);

            expiry
        });

        // Outside `with_state`, since the broadcasts run the handlers inline
        // and they are free to access the Matter state themselves
        if let Some(expiry) = expiry {
            self.matter.transport().notify_session_removed();

            expiry.notify(self);
        }
    }

    /// Answer a responding exchange using the `DataModel` instance wrapped by this exchange handler.
    ///
    /// A request that fails is answered with a status, unless it is a group message, which
    /// never gets an answer. So the error returned is the one of the exchange: there is
    /// nobody to answer, and nothing left to do but to drop the exchange.
    pub async fn handle(&self, exchange: &mut Exchange<'_>) -> Result<(), TransportError> {
        if exchange.rx().is_err() {
            exchange.recv_fetch().await?;
        }

        let is_groupcast = exchange.is_groupcast()?;

        let mut status = None;

        if let Err(err) = self.interact(exchange, is_groupcast).await {
            match err.code().status() {
                Ok(ImStatusErrorCode::Failure) => {
                    warn!("IM: Request failed: {:?}", err);
                    status = Some(ImStatusErrorCode::Failure);
                }
                Ok(code) => {
                    debug!("IM: Request rejected: {:?}", err);
                    status = Some(code);
                }
                Err(code) => return Err(err.convert(code).into()),
            }
        }

        if is_groupcast {
            return Ok(());
        }

        if let Some(status) = status {
            send_status(exchange, status.into()).await?;
        }

        exchange.acknowledge().await
    }

    /// Process the interaction that the message in `exchange` starts, including its response.
    async fn interact(
        &self,
        exchange: &mut Exchange<'_>,
        is_groupcast: bool,
    ) -> Result<(), InteractionError> {
        let mut opcode = Self::opcode(exchange)?;

        let timeout_instant = if opcode == OpCode::TimedRequest && !is_groupcast {
            let timeout = self.timed(exchange).await?;

            exchange.recv_fetch().await?;
            opcode = Self::opcode(exchange)?;

            if !matches!(opcode, OpCode::WriteRequest | OpCode::InvokeRequest) {
                return Err(ImStatusErrorCode::InvalidAction.into());
            }

            Some(timeout)
        } else {
            None
        };

        self.check_timeouts(Some(exchange.id()));

        match opcode {
            OpCode::WriteRequest => self.write(exchange, timeout_instant, is_groupcast).await,
            OpCode::InvokeRequest => self.invoke(exchange, timeout_instant, is_groupcast).await,
            OpCode::ReadRequest if !is_groupcast => self.read(exchange).await,
            OpCode::SubscribeRequest if !is_groupcast => self.subscribe(exchange).await,
            OpCode::ReportData if !is_groupcast => self.handle_report_data(exchange).await,
            // Does not start an interaction, or not as a group message
            _ => Err(ImStatusErrorCode::InvalidAction.into()),
        }
    }

    /// The opcode of the message in `exchange`.
    fn opcode(exchange: &Exchange<'_>) -> Result<OpCode, InteractionError> {
        let meta = exchange.rx()?.meta();

        if meta.proto_id != PROTO_ID_INTERACTION_MODEL {
            return Err(TransportError::from(TransportErrorCode::InvalidMessage).into());
        }

        Ok(meta
            .opcode()
            .map_err(|_| ImStatusErrorCode::InvalidAction)?)
    }

    /// The fabric and the node ID of the peer, or `None` if the session has no fabric.
    fn peer(
        &self,
        exchange: &Exchange<'_>,
    ) -> Result<Option<(NonZeroU8, NodeId)>, InteractionError> {
        exchange
            .transaction_id()
            .with_state(self.matter, |state| {
                let sess = exchange.id().session(state.sessions);

                Ok::<_, DmError>(
                    NonZeroU8::new(sess.get_local_fabric_idx()).zip(sess.get_peer_node_id()),
                )
            })
            .map_err(request_failed)
    }

    /// Respond to a `ReadReq` request.
    async fn read(&self, exchange: &mut Exchange<'_>) -> Result<(), InteractionError> {
        let (mut tx, rx) = self.buffers(exchange, false).await?;

        let read_req = ReadReq::new(TLVElement::new(&rx));
        debug!("IM: Read request: {:?}", read_req);

        let req = ReportDataReq::Read(&read_req);

        if !Self::validate_read(&req).map_err(undecodable)? {
            return Err(ImStatusErrorCode::InvalidAction.into());
        }

        let mut wb = WriteBuf::new(&mut tx);

        // Honor the `fabricFiltered` flag on the originating Read request.
        // When set, fabric-sensitive events emitted on other fabrics are
        // dropped before they reach the wire (Matter Core spec).
        let fabric_filtered = req.fabric_filtered().unwrap_or(true);

        let mut resp = ReportDataResponder::new(
            self.matter,
            &req,
            None,
            HandlerInvoker::new(exchange, self),
            EventReader::new(0, u64::MAX, fabric_filtered),
            &self.state.events,
        );

        resp.respond(&mut wb, true, true, &self.handler, false, |_, _, _| true)
            .await?;

        Ok(())
    }

    /// Whether the attribute paths of a read request are valid.
    ///
    /// Decodes the whole request, so that a malformed one is rejected before any of its data
    /// is reported.
    fn validate_read(req: &ReportDataReq<'_>) -> Result<bool, TlvError> {
        for path in req.attr_requests()?.into_iter().flatten() {
            if !Self::is_valid_wildcard(&path?) {
                return Ok(false);
            }
        }

        for path in req.event_requests()?.into_iter().flatten() {
            path?;
        }

        Self::decode_filters(req)?;

        Ok(true)
    }

    /// Decode the parts of a read or subscribe request other than its paths.
    fn decode_filters(req: &ReportDataReq<'_>) -> Result<(), TlvError> {
        req.fabric_filtered()?;

        for filter in req.event_filters()?.into_iter().flatten() {
            filter?;
        }

        for filter in req.dataver_filters()?.into_iter().flatten() {
            filter?;
        }

        Ok(())
    }

    /// Per Matter spec, when a path uses a wildcard cluster
    /// but specifies a concrete attribute id, that attribute id must be a
    /// global (system) attribute.
    fn is_valid_wildcard(path: &AttrPath) -> bool {
        path.cluster.is_some() || path.attr.is_none_or(Attribute::is_system_attr)
    }

    /// Respond to a `WriteReq` request.
    ///
    /// Arguments:
    /// - `exchange` - the exchange to respond to
    /// - `timeout_instant` - an optional timeout instant, if the request is a timed request
    async fn write(
        &self,
        exchange: &mut Exchange<'_>,
        timeout_instant: Option<Instant>,
        is_groupcast: bool,
    ) -> Result<(), InteractionError> {
        // Loop while there are more write request chunks to process
        loop {
            let (mut tx, rx) = self.buffers(exchange, true).await?;

            let req = WriteReq::new(TLVElement::new(&rx));
            debug!("IM: Write request: {:?}", req);

            Self::check_timed(timeout_instant, req.timed_request().map_err(undecodable)?)?;

            let more_chunks = Self::validate_write(&req).map_err(undecodable)?;

            let mut wb = WriteBuf::new(&mut tx);

            let mut resp =
                WriteResponder::new(self.matter, &req, HandlerInvoker::new(exchange, self));

            resp.respond(&mut wb, &self.handler, is_groupcast).await?;

            if !more_chunks {
                break Ok(());
            }

            // This write request is just one of the chunks, so we need to wait and process
            // the next chunk as well
            exchange.recv_fetch().await?;

            if Self::opcode(exchange)? != OpCode::WriteRequest {
                break Err(ImStatusErrorCode::InvalidAction.into());
            }
        }
    }

    /// Whether more chunks of the write request come after this one.
    ///
    /// Decodes the whole chunk, so that a malformed one is rejected before any of its
    /// attributes is written.
    fn validate_write(req: &WriteReq<'_>) -> Result<bool, TlvError> {
        req.supress_response()?;

        for data in &req.write_requests()? {
            data?;
        }

        req.more_chunks()
    }

    /// Respond to an `InvokeReq` request.
    ///
    /// Arguments:
    /// - `exchange` - the exchange to respond to
    /// - `timeout_instant` - an optional timeout instant, if the request is a timed request
    async fn invoke(
        &self,
        exchange: &mut Exchange<'_>,
        timeout_instant: Option<Instant>,
        is_groupcast: bool,
    ) -> Result<(), InteractionError> {
        let (mut tx, rx) = self.buffers(exchange, false).await?;

        let req = InvReq::new(TLVElement::new(&rx));
        debug!("IM: Invoke request: {:?}", req);

        Self::check_timed(timeout_instant, req.timed_request().map_err(undecodable)?)?;

        let max_paths = self.matter.dev_det().max_paths_per_invoke as usize;

        if !Self::validate_invoke(&req, max_paths).map_err(undecodable)? {
            return Err(ImStatusErrorCode::InvalidAction.into());
        }

        let mut wb = WriteBuf::new(&mut tx);

        let mut resp = InvokeResponder::new(self.matter, &req, HandlerInvoker::new(exchange, self));

        resp.respond(&mut wb, &self.handler, is_groupcast).await
    }

    /// Whether the request has no more than `max_paths` commands, which can be told apart.
    ///
    /// Decodes the whole request, so that a malformed one is rejected before any of its
    /// commands is invoked.
    fn validate_invoke(req: &InvReq<'_>, max_paths: usize) -> Result<bool, TlvError> {
        req.suppress_response()?;

        let Some(reqs) = req.inv_requests()? else {
            return Ok(true);
        };

        let mut count = 0;
        for r in &reqs {
            let _ = r?;
            count += 1;
        }

        if count > max_paths {
            return Ok(false);
        }

        // Per Matter Core spec: when an `InvokeRequestMessage`
        // carries multiple `CommandDataIB` entries, each MUST include a unique
        // `CommandRef` and the request paths SHALL be unique. `count` is bounded
        // by `max_paths_per_invoke` (typically a single-digit number), so the
        // O(n²) pairwise check below is cheaper than allocating buffers.
        if count > 1 {
            for (i, req_i) in reqs.iter().enumerate() {
                let req_i = req_i?;
                if req_i.command_ref.is_none() {
                    return Ok(false);
                }
                for req_j in reqs.iter().skip(i + 1) {
                    let req_j = req_j?;
                    if req_i.path == req_j.path || req_i.command_ref == req_j.command_ref {
                        return Ok(false);
                    }
                }
            }
        }

        Ok(true)
    }

    /// Respond to a `SubscribeReq` request by priming the subscription (i.e. doing an initial data report)
    /// and if the priming is successful, sending a `SubscribeResp` response to the peer and registering
    /// the subscription details in the `Subscriptions` instance.
    async fn subscribe(&self, exchange: &mut Exchange<'_>) -> Result<(), InteractionError> {
        let (mut tx, rx) = self.buffers(exchange, false).await?;

        let req = SubscribeReq::new(TLVElement::new(&rx));
        debug!("IM: Subscribe request: {:?}", req);

        let accessor = exchange
            .transaction_id()
            .accessor(self.matter, self.handler.aux_acl_enabled())
            .map_err(request_failed)?;

        let (min_int_secs, max_int_ceil, keep_subs) = self
            .validate_subscribe(&req, &accessor)
            .map_err(undecodable)?
            .ok_or(ImStatusErrorCode::InvalidAction)?;

        let (fab_idx, peer_node_id) = self
            .peer(exchange)?
            .ok_or(ImStatusErrorCode::UnsupportedAccess)?;

        if !keep_subs {
            self.state.subscriptions.replace(
                &self.subscriptions_buffers,
                fab_idx,
                peer_node_id,
                exchange.id().session_id(),
            );
        }

        let max_int_secs = self.max_int_secs(min_int_secs, max_int_ceil);

        let now = Instant::now();

        let mut rctx = self
            .state
            .subscriptions
            .add(
                now,
                fab_idx,
                peer_node_id,
                min_int_secs,
                max_int_secs,
                self.state.events.watermark(),
                &rx,
                &self.subscriptions_buffers,
            )
            .ok_or(ImStatusErrorCode::ResourceExhausted)?;

        let primed = self
            .report_data(&mut rctx, &mut tx, exchange, Some(&rx), true)
            .await?;

        // The subscription keeps a copy of the request
        drop(rx);

        if primed {
            exchange
                .send_with(|_, wb| {
                    SubscribeResp::write(wb, rctx.subscription().ids().id, max_int_secs)
                        .map_err(unwritable)?;
                    Ok::<_, InteractionError>(Some(OpCode::SubscribeResponse.into()))
                })
                .await?;

            rctx.set_keep();

            info!("Subscription {:?} primed", rctx.subscription().ids());

            // Commit the subscription into the table now (its `report_complete`
            // runs on `Drop`) and then wake the reporter so it can account for
            // the new subscription's deadline.
            drop(rctx);

            // Persist the (now-committed) table so this subscription can be
            // resumed across a reboot.
            self.persist_subscriptions();

            self.state.subscriptions.notification.notify();
        }

        Ok(())
    }

    /// The max interval this node grants a subscription that requests
    /// `min_int_floor` and `max_int_ceil`.
    fn max_int_secs(&self, min_int_floor: u16, max_int_ceil: u16) -> u16 {
        match self.matter.icd_advertisement() {
            Some(icd) => icd_max_int_secs(icd.idle_mode_duration_s, min_int_floor),
            None => subscription_max_int_secs(
                max_int_ceil,
                min_int_floor,
                self.matter.dev_det().min_subscription_max_interval_secs,
                self.matter.dev_det().max_subscription_max_interval_secs,
            ),
        }
    }

    /// Handle a server-initiated `ReportData` message — the controller /
    /// subscriber side of a subscription.
    ///
    /// After a controller establishes a subscription (via the IM client), the
    /// publisher pushes `ReportData` messages on fresh inbound exchanges for the
    /// life of the subscription. Those exchanges land here (the `InteractionModel`
    /// owns all inbound IM traffic); we parse each chunk, hand it to the
    /// `DataModel`'s [`ReportDataHandler`](crate::ReportDataHandler) side, and
    /// reply `StatusResponse` — `Success` when the handler accepts, or the
    /// handler's chosen status (e.g. `InvalidSubscription`) when it disowns the
    /// report. A pure accessory's handler always disowns reports, so this is inert
    /// for the accessory role.
    ///
    /// Mirrors the priming-chunk loop the IM client walks during subscribe
    /// establishment: for each chunk we ack with `StatusResponse(Success)` and
    /// fetch the next until `more_chunks` clears. The terminal MRP ack is left to
    /// the caller's `exchange.acknowledge()` (idempotent after our `send_status`).
    async fn handle_report_data(
        &self,
        exchange: &mut Exchange<'_>,
    ) -> Result<(), InteractionError> {
        // The peer identity is a property of the (secure) session, constant
        // across every chunk of this report.
        let (fabric_idx, peer_node_id) = self
            .peer(exchange)?
            .ok_or(ImStatusErrorCode::InvalidSubscription)?;

        loop {
            let (result, more_chunks, suppress_response) = {
                let rx = exchange.rx()?;
                let report = ReportDataResp::from_tlv(&TLVElement::new(rx.payload()))
                    .map_err(undecodable)?;

                let subscription = crate::SubscriptionCtx {
                    fabric_idx,
                    peer_node_id,
                    subscription_id: report.subscription_id,
                };

                // The report context is a `HandlerContext` (matter/crypto/kv/…)
                // over a shared borrow of the exchange, valid only for the
                // duration of this handler call — after which we resume the
                // mutable ack/fetch loop below.
                let ctx = report::ReportContextInstance::new(&*exchange, self, subscription);

                let result = self.report_handler.handle_report(ctx, &report).await;

                (
                    result,
                    report.more_chunks.unwrap_or(false),
                    report.suppress_response.unwrap_or(false),
                )
            };

            // Spec forbids `suppress_response=true` alongside `more_chunks=true`.
            if more_chunks && suppress_response {
                return Err(ImStatusErrorCode::InvalidAction.into());
            }

            // A non-Success handler result disowns the (sub)report; report the
            // status and stop — no point ack-ing further chunks of a report we
            // rejected.
            //
            // `SuppressResponse` only suppresses the *Success* StatusResponse: a
            // failure status MUST always be sent (Matter Core spec), so the
            // publisher can tear down a subscription we no longer track (e.g. our
            // `InvalidSubscription`). Sending it regardless of `suppress_response`.
            result.map_err(report_failed)?;

            if !suppress_response {
                send_status(exchange, ImStatusCode::Success).await?;
            }

            if !more_chunks {
                break;
            }

            // Next chunk rides in on the same exchange.
            exchange.recv_fetch().await?;

            if Self::opcode(exchange)? != OpCode::ReportData {
                return Err(ImStatusErrorCode::InvalidAction.into());
            }
        }

        Ok(())
    }

    /// Validates the subscription request and returns its min interval floor, its max interval
    /// ceiling, and whether the peer keeps its other subscriptions. `None` if it is not valid.
    ///
    /// Decodes the whole request, so that a malformed one is rejected before any of its data
    /// is reported.
    fn validate_subscribe(
        &self,
        req: &SubscribeReq<'_>,
        accessor: &Accessor<'_>,
    ) -> Result<Option<(u16, u16, bool)>, TlvError> {
        // A path that is unsupported or not accessible does not fail the request:
        // the priming report carries an error status for it, and the subscription
        // keeps the remaining paths. The request is rejected with `InvalidAction`
        // only if it is malformed, or if none of its paths is valid.
        let min_int_floor = req.min_int_floor()?;
        let max_int_ceil = req.max_int_ceil()?;
        let keep_subs = req.keep_subs()?;

        if min_int_floor > max_int_ceil {
            return Ok(None);
        }

        Self::decode_filters(&ReportDataReq::Subscribe(req))?;

        self.handler.access(|node| {
            let mut valid = false;

            for path in req.attr_requests()?.into_iter().flatten() {
                let path = path?;

                if !Self::is_valid_wildcard(&path) {
                    return Ok(None);
                }

                if !valid {
                    valid = if path.is_wildcard() {
                        node.has_accessible_attr(&path, accessor)
                    } else {
                        node.validate_attr_path(&path, false, false, accessor)
                            .is_ok()
                    };
                }
            }

            for path in req.event_requests()?.into_iter().flatten() {
                let path = path?;

                if !valid {
                    valid = if path.is_wildcard() {
                        node.has_accessible_event(&path, accessor)
                    } else {
                        node.validate_event_path(&path, accessor).is_ok()
                    };
                }
            }

            Ok(valid.then_some((min_int_floor, max_int_ceil, keep_subs)))
        })
    }

    /// Persist the current subscription table to `kv`, one record per key.
    ///
    /// A no-op when the store is a dummy (no scratch buffer). Best-effort: a
    /// persistence failure is logged but never propagated, so it cannot break
    /// reporting — persisting subscriptions is spec-optional.
    ///
    /// Compiled to a no-op unless the `persistent-subscriptions` feature is
    /// enabled, so the whole persistence path (TLV serialization, the key-value
    /// store writes) is dropped from a device that does not want it.
    #[cfg(feature = "persistent-subscriptions")]
    fn persist_subscriptions(&self) {
        let result = self.kv.access(|store, buf| {
            self.state
                .subscriptions
                .persist_all(&self.subscriptions_buffers, store, buf)
        });

        if let Err(e) = result {
            warn!("Failed to persist subscriptions: {:?}", e);
        }
    }

    #[cfg(not(feature = "persistent-subscriptions"))]
    #[inline(always)]
    fn persist_subscriptions(&self) {}

    /// Re-hydrate the subscription table from `kv` and re-arm the reporter.
    ///
    /// Driven by [`InteractionModel::startup`], after the events state has been
    /// loaded (the replayed subscriptions are primed against the loaded events
    /// watermark). Each persisted subscription is replayed into the table as a
    /// live (already primed) subscription; the reporter then reaches the
    /// subscriber on demand by establishing a session when the next report is
    /// due. No session is opened proactively here.
    ///
    /// A subscription that this node would now grant a different max interval
    /// (e.g. after an `IdleModeDuration` change) is not resumed: its subscriber
    /// knows only the max interval it was granted.
    ///
    /// Compiled to a no-op (returning `Ok`) unless the `persistent-subscriptions`
    /// feature is enabled.
    #[cfg(feature = "persistent-subscriptions")]
    fn resume_subscriptions(&self) -> Result<(), PersistError> {
        let now = Instant::now();
        let watermark = self.state.events.watermark();

        self.kv.access(|store, buf| {
            self.state.subscriptions.load_persist(
                &self.subscriptions_buffers,
                store,
                buf,
                now,
                watermark,
                |req| {
                    let req = SubscribeReq::new(TLVElement::new(req));

                    Ok(self.max_int_secs(req.min_int_floor()?, req.max_int_ceil()?))
                },
            )
        })?;

        // Wake the reporter so it accounts for the resumed subscriptions'
        // liveness deadlines.
        self.state.subscriptions.notification.notify();

        Ok(())
    }

    /// See the `persistent-subscriptions` variant above; a no-op when that
    /// feature is off.
    #[cfg(not(feature = "persistent-subscriptions"))]
    #[inline(always)]
    fn resume_subscriptions(&self) -> Result<(), PersistError> {
        Ok(())
    }

    /// Process all valid subscriptions in an endless loop, checking for changes
    /// and reporting them to the peers. Never returns.
    // TODO: Report from a small pool of initiators (e.g. one per subscriber), so that
    // a slow or unreachable subscriber does not hold up the reports to all others.
    async fn process_subscriptions(&self, matter: &Matter<'_>) -> Result<(), RunError> {
        loop {
            // Sleep until the soonest subscription deadline: the end of a
            // `min_int` quiet period for a subscription holding back a change,
            // or the chosen liveness wake point. A change, event, removal, a torn
            // down session, or a newly accepted subscription (the accept path
            // notifies) all wake the loop early. With no subscription there is
            // no deadline, so just wait to be notified.
            let mut notification = pin!(self.state.subscriptions.notification.wait());
            let mut session_removed = pin!(matter.transport().wait_session_removed());

            // An Intermittently Connected Device keeps its subscriptions alive
            // with its own wake-ups (see `KeepAlive::Icd`).
            let keep_alive = if matter.icd_advertisement().is_some() {
                KeepAlive::Icd
            } else {
                KeepAlive::Default
            };

            // With no subscription (or none primed) the deadline is `Instant::MAX`,
            // so the timer effectively never fires and the loop just waits to be
            // notified. On an idle ICD, it coincides with the ICD's own wake-up.
            let deadline = self.state.subscriptions.next_report_at(
                self.state.events.watermark(),
                keep_alive,
                &self.subscriptions_buffers,
            );
            let mut timeout = pin!(Timer::at(deadline));

            select3(&mut notification, &mut timeout, &mut session_removed).await;

            let now = Instant::now();

            // First remove all expired or no-longer valid subscriptions

            let mut removed_any = false;
            loop {
                let removed = self
                    .state
                    .subscriptions
                    .remove(&self.subscriptions_buffers, |sub| {
                        if sub.is_expired(now) {
                            return Some("expired");
                        }

                        matter.with_state(|state| {
                            if state.fabrics.get(sub.ids().fab_idx).is_none() {
                                return Some("fabric removed");
                            }

                            // A subscription is NOT dropped merely because the
                            // session it was accepted on is gone (eviction,
                            // peer-side re-handshake, unreachable peer, a received
                            // Close, ...): reports route by `(fabric, node)` and a
                            // fresh session is established on demand. A session
                            // ending is a transport event, not a subscription
                            // teardown. It ends only through its own lifecycle —
                            // `max_int` liveness timeout (handled above as
                            // "expired"), or the subscriber answering a report with
                            // a non-success status (handled in the report loop, which
                            // then purges the persisted record).
                            None
                        })
                    });

                removed_any |= removed;

                if !removed {
                    break;
                }
            }

            // Keep the persisted set an exact mirror of the (now-smaller) table:
            // any dropped subscription's record is removed so it will not be
            // resumed on the next reboot.
            if removed_any {
                self.persist_subscriptions();
            }

            // Now report while there are subscriptions which are due for reporting

            let event_numbers_watermark = self.state.events.watermark();

            // Track whether any subscription left the table during reporting (the
            // subscriber answered a report with a non-success status, i.e. a
            // deliberate unsubscribe, or a resumed one could not be reached), so
            // its persisted record can be purged.
            let mut dropped_any = false;

            // On an ICD, once a subscription reports, all of them do - empty if
            // they have nothing to report: the device is awake for it anyway, and
            // they then keep alive together rather than each with a wake-up of its
            // own.
            let report_all = keep_alive == KeepAlive::Icd
                && self.state.subscriptions.any_reportable(
                    now,
                    event_numbers_watermark,
                    keep_alive,
                    &self.subscriptions_buffers,
                );

            loop {
                let Some(mut rctx) = self.state.subscriptions.report(
                    now,
                    event_numbers_watermark,
                    keep_alive,
                    report_all,
                    &self.subscriptions_buffers,
                ) else {
                    break;
                };

                let send_if_empty = report_all || rctx.should_send_if_empty(keep_alive);

                let result = self
                    .process_subscription(matter, &mut rctx, send_if_empty)
                    .await;

                match result {
                    Ok(true) => rctx.set_keep(),
                    // Not kept: the subscriber tore the subscription down (or we
                    // could not report). Dropping it from the table on `rctx`
                    // drop means its persisted record must be purged too.
                    Ok(false) => dropped_any = true,
                    Err(e) => {
                        // Sessions to the subscriber are left alone. If the peer
                        // stopped acknowledging, the transport has already marked
                        // the session defunct, so the retry establishes a fresh one,
                        // unless the peer revives the session first. After any other
                        // failure the session is still healthy, and other exchanges
                        // may be using it.
                        let (fab_idx, peer_node_id) = {
                            let ids = rctx.subscription().ids();
                            (ids.fab_idx, ids.peer_node_id)
                        };

                        warn!(
                            "Error processing subscription (fab {}, node {:x}): {:?}",
                            fab_idx.get(),
                            peer_node_id,
                            e
                        );

                        // An ICD drops the subscription: retrying it would keep the
                        // device awake, and hold its sleep back for a subscriber
                        // that may well be gone for good.
                        //
                        // Otherwise, keep the subscription to retry, but do NOT
                        // advance its watermarks: the changes/events this report was
                        // carrying never reached the subscriber and must be re-sent.
                        // Unless this was the first report of a subscription resumed
                        // from persistent storage: that one is given up on.
                        if keep_alive == KeepAlive::Icd {
                            rctx.set_drop_failed();
                        } else {
                            rctx.set_keep_retry();
                        }

                        if !rctx.is_kept() {
                            dropped_any = true;
                        }
                    }
                }
            }

            // A subscription that was torn down during reporting is now gone from
            // the table; re-persist so the on-disk set stays an exact mirror and
            // the torn-down subscription is not resumed on the next reboot.
            if dropped_any {
                self.persist_subscriptions();
            }

            // Periodically trim changed-attr entries that have been reported by every
            // subscription, so the table does not accumulate stale promoted wildcards.
            self.state.subscriptions.purge_reported_changes();
        }
    }

    /// Process one valid subscription, reporting the data to the peer.
    async fn process_subscription(
        &self,
        matter: &Matter<'_>,
        rctx: &mut SubscriptionReport<'_, '_, NS>,
        send_if_empty: bool,
    ) -> Result<bool, InteractionError> {
        // Route the report by the subscriber's `(fabric, node)`: reuse the best
        // live session to that peer, or (with the `case-responder-only` feature
        // off) establish a fresh one on demand. A subscription is identified by
        // its id, not bound to the session it was accepted on.
        let ids = rctx.subscription().ids();
        // The `impl Crypto` of `HandlerContext::crypto`, not the `&C` of `Self::crypto`: with
        // `&C`, `rustc` cannot prove the future of `Self::run` `Send` (feature `send-sync`)
        let crypto = HandlerContext::crypto(self);
        let mut exchange =
            match Exchange::initiate(matter, crypto, ids.fab_idx, ids.peer_node_id).await {
                Ok(exchange) => exchange,
                Err(err) => {
                    // The caller only needs to know that the subscriber got no report
                    let code = match err.code() {
                        ScErrorCode::Transport(code) => code,
                        _ => {
                            warn!("No session for subscription {:?}: {:?}", ids, err);
                            TransportErrorCode::NoSession
                        }
                    };

                    return Err(err.convert(InteractionErrorCode::from(code)).into());
                }
            };

        let max_tx = exchange.max_tx_payload_size()?;

        // Without a buffer, the report fails like any other, and is retried
        let mut tx = self
            .buffers
            .get(max_tx)
            .await
            .ok_or(ImStatusErrorCode::ResourceExhausted)?;

        let session_id = exchange.id().session_id();

        let report = self.report_data(rctx, &mut tx, &mut exchange, None, send_if_empty);
        let replaced = self.state.subscriptions.wait_report_replaced(session_id);

        let primed = match select(report, replaced).await {
            Either::First(primed) => primed?,
            Either::Second(()) => {
                // Dropping the exchange stops its retransmissions, closing its session
                // if one is pending
                warn!(
                    "Subscription {:?} replaced over another session; aborting its report",
                    rctx.subscription().ids()
                );

                return Ok(false);
            }
        };

        exchange.acknowledge().await?;

        Ok(primed)
    }

    /// Process a `TimedReq` request, which is used to set a timeout for the following Write/Invoke request.
    async fn timed(&self, exchange: &mut Exchange<'_>) -> Result<Instant, InteractionError> {
        let req = get_root_node_struct(exchange.rx()?.payload())
            .and_then(|root| TimedReq::from_tlv(&root))
            .map_err(undecodable)?;
        debug!("IM: Timed request: {:?}", req);

        let timeout_instant = req.timeout_instant();

        send_status(exchange, ImStatusCode::Success).await?;

        Ok(timeout_instant)
    }

    /// Check whether a write or an invoke request is timed when it should be, and in time.
    ///
    /// Arguments:
    /// - `timeout_instant` - until when the request can be made, if it follows a timed request
    /// - `timed_req` - whether the request says that it follows a timed request
    fn check_timed(
        timeout_instant: Option<Instant>,
        timed_req: bool,
    ) -> Result<(), ImStatusErrorCode> {
        if timed_req != timeout_instant.is_some() {
            Err(ImStatusErrorCode::TimedRequestMisMatch)
        } else if timeout_instant.is_some_and(|timeout_instant| Instant::now() > timeout_instant) {
            Err(ImStatusErrorCode::Timeout)
        } else {
            Ok(())
        }
    }

    /// A utility to respond with a `ReportData` response to a subscription request, which is used to report data to the peer.
    ///
    /// Arguments:
    /// - `rctx` - the subscription to report on
    /// - `tx` - the TX buffer to write the response to
    /// - `exchange` - the exchange to respond to
    /// - `priming_req` - the subscribe request, for the priming report. The subscription
    ///   keeps a copy of it, but possibly without its data version filters
    /// - `send_if_empty` - whether to send the report even if it has no data
    async fn report_data(
        &self,
        rctx: &mut SubscriptionReport<'_, '_, NS>,
        tx: &mut [u8],
        exchange: &mut Exchange<'_>,
        priming_req: Option<&[u8]>,
        send_if_empty: bool,
    ) -> Result<bool, InteractionError>
    where
        T: DataModel,
    {
        let mut wb = WriteBuf::new(tx);

        let sub_req = SubscribeReq::new(TLVElement::new(priming_req.unwrap_or(rctx.rx())));
        let req = if priming_req.is_some() {
            ReportDataReq::Subscribe(&sub_req)
        } else {
            ReportDataReq::SubscribeReport(&sub_req)
        };

        // Honor the `fabricFiltered` flag on the originating Subscribe request.
        // When set, fabric-sensitive events emitted on other fabrics are
        // dropped before they reach the wire (Matter Core spec).
        let fabric_filtered = req.fabric_filtered().unwrap_or(true);

        let mut resp = ReportDataResponder::new(
            self.matter,
            &req,
            Some(rctx.subscription().ids().id),
            HandlerInvoker::new(exchange, self),
            EventReader::new(
                rctx.max_seen_event_number(),
                rctx.next_max_seen_event_number(),
                fabric_filtered,
            ),
            &self.state.events,
        );

        let sub_valid = resp
            .respond(
                &mut wb,
                false,
                send_if_empty,
                &self.handler,
                !rctx.is_priming(),
                |e, c, a| rctx.should_report_attr(e, c, a),
            )
            .await?;

        if !resp.sent {
            rctx.set_unsent();
        }

        if !sub_valid {
            warn!(
                "Subscription {:?} removed during reporting",
                rctx.subscription().ids()
            );
        }

        Ok(sub_valid)
    }

    /// A utility to fetch a pair of TX/RX buffers for processing an Interaction Model request.
    ///
    /// Fails with the status `Busy` if there are no free buffers available.
    ///
    /// Upon returning:
    /// - The RX buffer will contain the payload of the received Interaction Model request
    /// - The TX buffer will be ready to be written to. It will be `exchange.max_tx_payload_size()`
    ///   long - but no longer than a UDP message if `small_tx`
    ///
    /// Arguments:
    /// - `small_tx` - whether the response always fits a UDP message, even on a session
    ///   which carries larger ones. Write responses do: they are statuses, which are chunked
    async fn buffers(
        &self,
        exchange: &mut Exchange<'_>,
        small_tx: bool,
    ) -> Result<(B::Buffer<'a>, B::Buffer<'a>), InteractionError> {
        let mut tx_len = exchange.max_tx_payload_size()?;
        if small_tx {
            tx_len = tx_len.min(MAX_TX_UDP_PAYLOAD_SIZE);
        }

        let tx = self.buffer(tx_len).await?;
        let mut rx = self.buffer(exchange.rx()?.payload().len()).await?;

        rx.copy_from_slice(exchange.rx()?.payload());

        exchange.rx_done()?;

        Ok((tx, rx))
    }

    /// A utility to fetch a buffer of `len` bytes for processing an Interaction Model request.
    ///
    /// Fails with the status `Busy` if there is no free buffer available.
    ///
    /// Upon returning, the contents of the buffer are unspecified.
    async fn buffer(&self, len: usize) -> Result<B::Buffer<'a>, ImStatusErrorCode> {
        self.buffers.get(len).await.ok_or(ImStatusErrorCode::Busy)
    }
}

/// A utility to send a status response to the peer.
pub(crate) async fn send_status(
    exchange: &mut Exchange<'_>,
    status: ImStatusCode,
) -> Result<(), TransportError> {
    exchange
        .send_with(|_, wb| {
            StatusResp::write(wb, status)
                .map_err(|err| err.convert(TransportErrorCode::BufferTooSmall))?;

            Ok(Some(OpCode::StatusResponse.into()))
        })
        .await
}

impl<C, B, T, K, R, const NS: usize, const NE: usize> InteractionModel<'_, C, B, T, K, R, NS, NE>
where
    C: Crypto,
    B: ByteBuffers,
    T: DataModel,
    K: KvBlobStoreAccess,
{
    /// The node's resource-utilisation metrics, for the `GeneralDiagnostics`
    /// cluster's `DeviceLoadStatus` attribute.
    ///
    /// `fab_idx` is the fabric of the reading subject, for
    /// `CurrentSubscriptionsForFabric`; pass `None` when no fabric is in scope.
    ///
    /// Handlers reach this through [`ImStats::device_load`] rather than calling
    /// it directly, but it is public so a controller can query its own load.
    ///
    /// Deliberately free of the `R: ReportDataHandler` bound the other
    /// `InteractionModel` methods carry: the figures come from the transport and
    /// the subscriptions table, so both the accessory and controller roles can
    /// report them.
    pub fn load_stats(&self, fab_idx: Option<NonZeroU8>) -> DeviceLoad {
        let message_counters = self.matter.transport().counters();

        DeviceLoad {
            total_im_messages_sent: message_counters.im_sent,
            total_im_messages_received: message_counters.im_received,
            ..self.state.subscriptions().load_stats(fab_idx)
        }
    }
}

impl<C, B, T, K, R, const NS: usize, const NE: usize> ImStats
    for InteractionModel<'_, C, B, T, K, R, NS, NE>
where
    R: MaybeSendSync,
    C: Crypto,
    B: ByteBuffers,
    T: DataModel,
    K: KvBlobStoreAccess,
{
    fn device_load(&self, fab_idx: Option<NonZeroU8>) -> DeviceLoad {
        self.load_stats(fab_idx)
    }

    fn has_subscription_for(&self, fab_idx: NonZeroU8, node_id: NodeId) -> bool {
        self.state
            .subscriptions()
            .has_subscription_for(fab_idx, node_id)
    }

    async fn wait_report_failed(&self) {
        self.state.subscriptions().wait_report_failed().await
    }

    fn next_keep_alive_at(&self) -> Option<Instant> {
        self.state.subscriptions().next_keep_alive_at()
    }
}

impl<C, B, T, K, R, const NS: usize, const NE: usize> HandlerContext
    for InteractionModel<'_, C, B, T, K, R, NS, NE>
where
    C: Crypto,
    B: ByteBuffers,
    T: DataModel,
    K: KvBlobStoreAccess,
    R: MaybeSendSync,
{
    fn utc_time(&self) -> UtcTime {
        self.matter.with_state(|state| state.rtc.utc_time())
    }

    fn crypto(&self) -> impl Crypto + '_ {
        &self.crypto
    }

    fn kv(&self) -> impl KvBlobStoreAccess + '_ {
        &self.kv
    }

    fn metadata(&self) -> impl Metadata + '_ {
        &self.handler
    }

    fn handler(&self) -> impl AsyncHandler + '_ {
        &self.handler
    }

    fn buffers(&self) -> impl ByteBuffers + '_ {
        self.buffers
    }

    fn im_stats(&self) -> impl ImStats + '_ {
        self
    }

    fn notify_fabric_removed(&self, fab_idx: NonZeroU8) {
        if let Err(e) = self.broadcast_lifecycle(LifecycleOp::FabricRemoval { fab_idx }) {
            warn!(
                "Failed to broadcast the removal of fabric {}: {:?}",
                fab_idx, e
            );
        }

        #[cfg(feature = "groups")]
        self.matter.transport().notify_groups_changed();
    }

    // All broadcasts share this copy of the handlers' `lifecycle` code
    #[inline(never)]
    fn broadcast_lifecycle(&self, op: LifecycleOp) -> Result<(), DmError> {
        self.handler.lifecycle(self, op)
    }
}

impl<C, B, T, K, R, const NS: usize, const NE: usize> AttrChangeNotifier
    for InteractionModel<'_, C, B, T, K, R, NS, NE>
where
    C: Crypto,
    B: ByteBuffers,
    T: DataModel,
    K: KvBlobStoreAccess,
{
    fn notify_attr_changed(&self, endpoint_id: EndptId, cluster_id: ClusterId, attr_id: AttrId) {
        self.handler.bump_dataver(MatchContextInstance::new(
            Some(endpoint_id),
            Some(cluster_id),
        ));
        self.state
            .subscriptions
            .notify_attr_changed(endpoint_id, cluster_id, attr_id);
    }

    fn notify_cluster_changed(&self, endpoint_id: EndptId, cluster_id: ClusterId) {
        self.handler.bump_dataver(MatchContextInstance::new(
            Some(endpoint_id),
            Some(cluster_id),
        ));
        self.state
            .subscriptions
            .notify_cluster_changed(endpoint_id, cluster_id);
    }

    fn notify_endpoint_changed(&self, endpoint_id: EndptId) {
        self.handler.bump_endpoint_dataver(endpoint_id);
        self.state
            .subscriptions
            .notify_endpoint_changed(endpoint_id)
    }

    fn notify_all_changed(&self) {
        self.handler
            .bump_dataver(MatchContextInstance::new(None, None));
        self.state.subscriptions.notify_all_changed()
    }
}

impl<C, B, T, K, R, const NS: usize, const NE: usize> EventEmitter
    for InteractionModel<'_, C, B, T, K, R, NS, NE>
where
    C: Crypto,
    B: ByteBuffers,
    T: DataModel,
    K: KvBlobStoreAccess,
{
    fn emit_event<F>(
        &self,
        endpoint_id: EndptId,
        cluster_id: ClusterId,
        event_id: EventId,
        priority: EventPriority,
        f: F,
    ) -> Result<EventNumber, EventError>
    where
        F: FnOnce(EventTLVWrite<'_>) -> Result<(), TlvError>,
    {
        let event_number =
            self.state
                .events
                .push(endpoint_id, cluster_id, event_id, priority, &self.kv, f)?;

        self.state
            .subscriptions
            .notify_event_emitted(endpoint_id, cluster_id, event_id);

        Ok(event_number)
    }

    // The node's own one-field events (and the handlers' ones) share this copy
    // of the events queue code. A failure to emit is also logged here.
    #[inline(never)]
    fn emit_u32_event(
        &self,
        endpoint_id: EndptId,
        cluster_id: ClusterId,
        event_id: EventId,
        priority: EventPriority,
        value: u32,
    ) -> Result<EventNumber, EventError> {
        let result = self.emit_event(endpoint_id, cluster_id, event_id, priority, |mut tw| {
            tw.start_struct(&EVENT_DATA_TAG)?;
            tw.u32(&TLVTag::Context(0), value)?;
            tw.end_container()
        });

        if let Err(e) = &result {
            warn!(
                "Failed to emit event {}/{}/{}: {:?}",
                endpoint_id, cluster_id, event_id, e
            );
        }

        result
    }
}

pub enum RespondOutcome {
    Accepted,
    Rejected,
    Empty,
}

/// This type responds with a `ReportData` response to all of:
/// - A `ReadReq`
/// - A `SubscribeReq`
/// - A `SubscribeReportReq` (i.e. once a valid recorded subscription is detected as in a need to be reported on)
///
/// The responder handles chunking as needed. I.e. if reported data is too large to fit into a single
/// Matter message, it will send the data in multiple chunks (i.e. with multiple Matter messages), waiting for
/// a `Success` response from the peer after each chunk, and then continuing to send the next chunk until all data is sent.
struct ReportDataResponder<'m, 'a, 'b, 'c, const NE: usize, C> {
    matter: &'m Matter<'m>,
    req: &'a ReportDataReq<'a>,
    subscription_id: Option<u32>,
    invoker: HandlerInvoker<'b, 'c, C>,
    event_reader: EventReader,
    events: &'a Events<NE>,
    /// Whether anything was sent to the peer.
    sent: bool,
    /// The length of the message under way before its first list.
    header_len: usize,
    /// How much of `LONG_READS_TLV_RESERVE_SIZE` the message under way did not use yet.
    reserved: usize,
}

impl<'m, 'a, 'b, 'c, const NE: usize, C> ReportDataResponder<'m, 'a, 'b, 'c, NE, C>
where
    C: HandlerContext,
{
    // This is the amount of space we reserve for the structure/array closing TLVs
    // to be attached towards the end of long reads
    const LONG_READS_TLV_RESERVE_SIZE: usize = 24;

    // The size of the start of a list with a context tag, and of its end
    const LIST_START_SIZE: usize = 2;
    const LIST_END_SIZE: usize = 1;

    /// Create a new `ReportDataResponder`.
    const fn new(
        matter: &'m Matter<'m>,
        req: &'a ReportDataReq<'a>,
        subscription_id: Option<u32>,
        invoker: HandlerInvoker<'b, 'c, C>,
        event_reader: EventReader,
        events: &'a Events<NE>,
    ) -> Self {
        Self {
            matter,
            req,
            subscription_id,
            invoker,
            event_reader,
            events,
            sent: false,
            header_len: 0,
            reserved: 0,
        }
    }

    /// Respond to the request with a `ReportData` response, possibly with more than one
    /// chunk if the data is too large to fit into a single Matter message.
    ///
    /// Arguments:
    /// - `wb` - the buffer to use while sending the response
    /// - `suppress_last_resp` - whether to suppress the response from the peer. When multiple Matter messages are
    ///   being sent due to chunking, this is valid for the last chunk only, as the others - by necessity need to have a
    ///   status response by the other peer
    /// - `changes_only` - whether to leave out the attributes whose changes are omitted (see [`expand_read`])
    async fn respond<M, F>(
        &mut self,
        wb: &mut WriteBuf<'_>,
        suppress_last_resp: bool,
        send_if_empty: bool,
        metadata: M,
        changes_only: bool,
        mut filter: F,
    ) -> Result<bool, InteractionError>
    where
        M: Metadata,
        F: FnMut(EndptId, ClusterId, u32) -> bool,
    {
        let accessor = self
            .invoker
            .exchange()
            .transaction_id()
            .accessor(self.matter, metadata.aux_acl_enabled())
            .map_err(request_failed)?;

        let mut empty = true;

        self.start_reply(wb).map_err(unwritable)?;

        if !self
            .report_attributes(
                wb,
                &mut empty,
                &metadata,
                &accessor,
                changes_only,
                &mut filter,
            )
            .await?
        {
            return Ok(false);
        }

        if !self
            .report_events(wb, &mut empty, &metadata, &accessor)
            .await?
        {
            return Ok(false);
        }

        if send_if_empty || !empty {
            self.send(ReportDataChunkState::Done, suppress_last_resp, wb)
                .await
        } else {
            debug!("No data to report, skipping sending ReportData response");

            Ok(true)
        }
    }

    async fn report_attributes<M, F>(
        &mut self,
        wb: &mut WriteBuf<'_>,
        empty: &mut bool,
        metadata: M,
        accessor: &Accessor<'_>,
        changes_only: bool,
        mut filter: F,
    ) -> Result<bool, InteractionError>
    where
        M: Metadata,
        F: FnMut(EndptId, ClusterId, u32) -> bool,
    {
        if self.req.attr_requests().map_err(undecodable)?.is_none() {
            return Ok(true);
        }

        self.start_list(ReportDataRespTag::AttributeReports, wb)
            .map_err(unwritable)?;

        for item in expand_read(&metadata, self.req, accessor, changes_only, &mut filter)
            .map_err(undecodable)?
        {
            let item = item.map_err(undecodable)?;

            *empty = false;

            while let Err(err) = self.invoker.process_read(&item, &mut *wb).await {
                if err.code() != DmErrorCode::TlvNoSpace {
                    return Err(request_failed(err));
                }

                let array_attr = item.as_ref().ok().filter(|attr| {
                    attr.list_index.is_none()
                        // The whole attribute is requested
                        // Check if it is an array, and if so, send it as individual items instead
                        && attr.array
                });

                if let Some(array_attr) = array_attr {
                    if self.send_array_items(array_attr, wb).await? {
                        break;
                    } else {
                        return Ok(false);
                    }
                }

                debug!("<<< No TX space, chunking >>>");
                if !self
                    .send(ReportDataChunkState::ChunkingAttributes, false, wb)
                    .await?
                {
                    return Ok(false);
                }
            }
        }

        self.end_list(wb).map_err(unwritable)?;

        Ok(true)
    }

    async fn report_events<M>(
        &mut self,
        wb: &mut WriteBuf<'_>,
        empty: &mut bool,
        metadata: M,
        accessor: &Accessor<'_>,
    ) -> Result<bool, InteractionError>
    where
        M: Metadata,
    {
        let Some(event_reqs) = self.req.event_requests().map_err(undecodable)? else {
            return Ok(true);
        };

        let event_filters = self.req.event_filters().map_err(undecodable)?;

        self.start_list(ReportDataRespTag::EventReports, wb)
            .map_err(unwritable)?;

        // Validate concrete event paths against node metadata
        // and emit EventStatusIB for non-wildcard paths that don't match.
        // Not done in the later reports of a subscription, which cover its valid paths only
        let report_statuses = !matches!(self.req, ReportDataReq::SubscribeReport(_));

        for event_req in event_reqs.iter() {
            let path = event_req.map_err(undecodable)?;

            if report_statuses && !path.is_wildcard() {
                if let Err(status) =
                    metadata.access(|node| node.validate_event_path(&path, accessor))
                {
                    if matches!(status, ImStatusErrorCode::UnsupportedEvent) {
                        // The spec asks for an `UnsupportedEvent` status, but the C++ SDK sends none
                        // for an unknown event of an existing cluster, and its `TestEventsById.yaml`
                        // expects an empty response
                        continue;
                    }

                    *empty = false;

                    let resp = EventResp::Status(EventStatus::new(path, status.into(), None));

                    while let Err(err) = resp.to_tlv(&TLVTag::Anonymous, &mut *wb) {
                        if err.code() != TlvErrorCode::NoSpace {
                            return Err(unwritable(err));
                        }

                        debug!("<<< No TX space, chunking >>>");
                        if !self
                            .send(ReportDataChunkState::ChunkingEvents, false, &mut *wb)
                            .await?
                        {
                            return Ok(false);
                        }
                    }
                }
            }
        }

        loop {
            let finished = self
                .events
                .fetch(|events| {
                    metadata.access(|node| {
                        for event in events {
                            let result = self.event_reader.process_read(
                                event,
                                &event_reqs,
                                &event_filters,
                                node,
                                accessor,
                                &mut *wb,
                            );

                            match result {
                                Ok(true) => *empty = false,
                                Ok(false) => (),
                                Err(err) if err.code() == TlvErrorCode::NoSpace => {
                                    return Ok(false);
                                }
                                Err(err) => return Err(err),
                            }
                        }

                        Ok(true)
                    })
                })
                .map_err(unwritable)?;

            if finished {
                break;
            }

            debug!("<<< No TX space, chunking >>>");
            if !self
                .send(ReportDataChunkState::ChunkingEvents, false, wb)
                .await?
            {
                return Ok(false);
            }
        }

        self.end_list(wb).map_err(unwritable)?;

        Ok(true)
    }

    /// Send the items of an array attribute one by one, until the end of the array is reached.
    ///
    /// The data is potentially sent in multiple chunks if it cannot fit into a single Matter message.
    ///
    /// Arguments:
    /// - `attr` - the array attribute to send the items of
    /// - `wb` - the buffer to use while sending the items
    async fn send_array_items(
        &mut self,
        attr: &AttrDetails,
        wb: &mut WriteBuf<'_>,
    ) -> Result<bool, InteractionError> {
        let mut item = attr.clone();

        // First generate an empty array
        let mut list_index = None;
        item.list_chunked = true;
        item.list_index = Some(Nullable::new(list_index));

        // The status of the attribute, once an item fails. It replaces the items sent so far
        let mut failed = None;

        loop {
            let result = match failed {
                None => self.invoker.process_read_item(&item, &mut *wb).await,
                Some(status) => HandlerInvoker::<C>::write_status(attr, status, &mut *wb)
                    .map(|()| Err(None))
                    .map_err(DmError::from),
            };

            match result {
                Ok(Ok(())) => {
                    // The empty array payload was sent
                    // Now iterate over the array and send each item one by one as separate payload

                    let new_list_index = if let Some(list_index) = list_index {
                        list_index + 1
                    } else {
                        0
                    };

                    list_index = Some(new_list_index);
                    item.list_index = Some(Nullable::some(new_list_index));
                }
                // Got to the end of the array, or its status is written
                Ok(Err(None)) => break,
                Ok(Err(Some(status))) => failed = Some(status),
                Err(err) if err.code() == DmErrorCode::TlvNoSpace => {
                    debug!("<<< No TX space, chunking >>>");
                    if !self
                        .send(ReportDataChunkState::ChunkingAttributes, false, wb)
                        .await?
                    {
                        return Ok(false);
                    }
                }
                Err(err) => return Err(request_failed(err)),
            }
        }

        Ok(true)
    }

    /// Send the reply to the peer, potentially opening another reply.
    ///
    /// Arguments:
    /// - `state`: tracks chunking state - are we just sending a chunk packet or are we done and wrapping up?
    /// - `suppress_last_resp`: whether to suppress the response from the peer, this is ignored if state is != Done
    /// - `wb`: the buffer containing the reply. Once the reply is sent, the buffer is re-initialized for a new reply if `more_chunks` is `true`
    ///
    /// Returns `false` if there is nothing more to send: the last reply was sent with its response
    /// suppressed, or the peer does not want any more.
    async fn send(
        &mut self,
        state: ReportDataChunkState,
        suppress_last_resp: bool,
        wb: &mut WriteBuf<'_>,
    ) -> Result<bool, InteractionError> {
        let next_list = match state {
            ReportDataChunkState::ChunkingAttributes => Some(ReportDataRespTag::AttributeReports),
            ReportDataChunkState::ChunkingEvents => Some(ReportDataRespTag::EventReports),
            ReportDataChunkState::Done => None,
        };

        if next_list.is_some() && wb.get_tail() <= self.header_len + Self::LIST_START_SIZE {
            // What does not fit in an empty message does not fit in the next one either
            return Err(ImStatusErrorCode::Failure.into());
        }

        self.end_reply(state, suppress_last_resp, wb)
            .map_err(unwritable)?;

        self.sent = true;

        self.invoker
            .exchange()
            .send(OpCode::ReportData, wb.as_slice())
            .await?;

        if next_list.is_none() && suppress_last_resp {
            return Ok(false);
        }

        let cont = self.recv_status_success().await?;

        if let Some(next_list) = next_list {
            self.start_reply(wb)
                .and_then(|_| self.start_list(next_list, wb))
                .map_err(unwritable)?;
        }

        Ok(cont)
    }

    /// Receive a status response from the peer
    ///
    /// Return `Ok(true)` if the response is a success response, or `Ok(false)` if the peer ended the
    /// interaction: with another status, or by sending something else, which is answered with `INVALID_ACTION`.
    async fn recv_status_success(&mut self) -> Result<bool, TransportError> {
        let exchange = self.invoker.exchange();

        let rx = exchange.recv().await?;
        let meta = rx.meta();

        let is_status = meta.proto_id == PROTO_ID_INTERACTION_MODEL
            && meta.proto_opcode == OpCode::StatusResponse as u8;

        let status = is_status
            .then(|| {
                get_root_node_struct(rx.payload()).and_then(|root| StatusResp::from_tlv(&root))
            })
            .and_then(Result::ok)
            .map(|resp| resp.status);

        drop(rx);

        match status {
            Some(ImStatusCode::Success) => Ok(true),
            Some(status) => {
                warn!("Got status response {:?}, aborting interaction", status);

                exchange.acknowledge().await?;

                Ok(false)
            }
            None => {
                warn!("Got something else than a status response, aborting interaction");

                send_status(exchange, ImStatusErrorCode::InvalidAction.into()).await?;

                Ok(false)
            }
        }
    }

    /// Start one of the lists of a reply.
    ///
    /// In the reserved space, as the previous list may have taken all of the rest.
    fn start_list(
        &mut self,
        tag: ReportDataRespTag,
        wb: &mut WriteBuf<'_>,
    ) -> Result<(), TlvError> {
        self.release(Self::LIST_START_SIZE, wb)?;
        wb.start_array(&TLVTag::Context(tag as u8))
    }

    /// End one of the lists of a reply, in the reserved space as well.
    fn end_list(&mut self, wb: &mut WriteBuf<'_>) -> Result<(), TlvError> {
        self.release(Self::LIST_END_SIZE, wb)?;
        wb.end_container()
    }

    /// Make `size` bytes of the reserved space available for writing.
    fn release(&mut self, size: usize, wb: &mut WriteBuf<'_>) -> Result<(), TlvError> {
        wb.expand(size)
            .map_err(|err| err.convert(TlvErrorCode::NoSpace))?;
        self.reserved -= size;

        Ok(())
    }

    /// Start a reply by initializing the `WriteBuf` and writing the initial TLVs.
    fn start_reply(&mut self, wb: &mut WriteBuf<'_>) -> Result<(), TlvError> {
        wb.reset();
        wb.shrink(Self::LONG_READS_TLV_RESERVE_SIZE)
            .map_err(|err| err.convert(TlvErrorCode::NoSpace))?;
        self.reserved = Self::LONG_READS_TLV_RESERVE_SIZE;

        wb.start_struct(&TLVTag::Anonymous)?;

        if let Some(subscription_id) = self.subscription_id {
            assert!(matches!(
                self.req,
                ReportDataReq::Subscribe(_) | ReportDataReq::SubscribeReport(_)
            ));
            wb.u32(
                &TLVTag::Context(ReportDataRespTag::SubscriptionId as u8),
                subscription_id,
            )?;
        } else {
            assert!(matches!(self.req, ReportDataReq::Read(_)));
        }

        self.header_len = wb.get_tail();

        Ok(())
    }

    /// End a reply by writing the closing TLVs and potentially indicating that there are more chunks to send.
    fn end_reply(
        &mut self,
        state: ReportDataChunkState,
        suppress_resp: bool,
        wb: &mut WriteBuf<'_>,
    ) -> Result<(), TlvError> {
        self.release(self.reserved, wb)?;

        match state {
            ReportDataChunkState::ChunkingAttributes | ReportDataChunkState::ChunkingEvents => {
                wb.end_container()?;
                wb.bool(
                    &TLVTag::Context(ReportDataRespTag::MoreChunkedMsgs as u8),
                    true,
                )?;
            }
            ReportDataChunkState::Done => {
                if suppress_resp {
                    wb.bool(
                        &TLVTag::Context(ReportDataRespTag::SupressResponse as u8),
                        true,
                    )?;
                }
            }
        };

        end_message(wb)
    }
}

/// End a message of the Interaction Model.
fn end_message(wb: &mut WriteBuf<'_>) -> Result<(), TlvError> {
    // InteractionModelRevision is mandatory in all IM messages from
    // Matter 1.0 onward (TLV tag 0xFF). matter.js validates this
    // strictly and refuses to commission devices that omit it; the
    // reference chip-tool happens to tolerate the absence.
    wb.u8(
        &TLVTag::Context(crate::encoding::IM_REVISION_TAG),
        IM_REVISION,
    )?;

    wb.end_container()
}

/// Used to avoid duplicating the chunking logic for events and attributes; they both
/// share the same write path when the current packet fills up, and use this to determine
/// which field they should be setting up an array in for more output in the next packet
#[derive(Clone, Copy)]
enum ReportDataChunkState {
    ChunkingAttributes,
    ChunkingEvents,
    Done,
}

/// This type responds to a `WriteReq` by invoking the
/// corresponding handlers for each write attribute in the request.
///
/// The responser assumes that all response data can fit in a single Matter message,
/// which is a fair assumption and as per the Matter spec, in that the response of a
/// write request is always shorter than the write request itself, so given that the
/// write request fits in a single Matter message, the write reponse should as well.
///
/// With that said, the write request might itself be just one out of many chunks that
/// the other peers is sending, but processing all of those chunks is not done here,
/// but is rather - a responsibility of the caller who should call in a loop `WriteResponder::respond`
/// for all the chunks of the write request, until the `WriteReq::more_chunks()` returns `false`.
struct WriteResponder<'m, 'a, 'b, 'c, C> {
    matter: &'m Matter<'m>,
    req: &'a WriteReq<'a>,
    invoker: HandlerInvoker<'b, 'c, C>,
}

impl<'m, 'a, 'b, 'c, C> WriteResponder<'m, 'a, 'b, 'c, C>
where
    C: HandlerContext,
{
    /// Create a new `WriteResponder`.
    const fn new(
        matter: &'m Matter<'m>,
        req: &'a WriteReq<'a>,
        invoker: HandlerInvoker<'b, 'c, C>,
    ) -> Self {
        Self {
            matter,
            req,
            invoker,
        }
    }

    /// Respond to the write request by processing each write attribute in the request
    /// and sending a response back.
    async fn respond<M>(
        &mut self,
        wb: &mut WriteBuf<'_>,
        metadata: M,
        suppress_resp: bool,
    ) -> Result<(), InteractionError>
    where
        M: Metadata,
    {
        let accessor = self
            .invoker
            .exchange()
            .transaction_id()
            .accessor(self.matter, metadata.aux_acl_enabled())
            .map_err(request_failed)?;

        Self::start_reply(wb).map_err(unwritable)?;

        for item in expand_write(metadata, self.req, &accessor).map_err(undecodable)? {
            self.invoker
                .process_write(&item.map_err(undecodable)?, &mut *wb)
                .await
                .map_err(request_failed)?;
        }

        if suppress_resp {
            return Ok(());
        }

        Self::end_reply(wb).map_err(unwritable)?;

        self.invoker
            .exchange()
            .send(OpCode::WriteResponse, wb.as_slice())
            .await?;

        Ok(())
    }

    /// Start the reply, up to and including the start of the list of statuses.
    fn start_reply(wb: &mut WriteBuf<'_>) -> Result<(), TlvError> {
        wb.reset();

        wb.start_struct(&TLVTag::Anonymous)?;
        wb.start_array(&TLVTag::Context(WriteRespTag::WriteResponses as u8))
    }

    /// End the reply, from the end of the list of statuses on.
    fn end_reply(wb: &mut WriteBuf<'_>) -> Result<(), TlvError> {
        wb.end_container()?;

        end_message(wb)
    }
}

/// This type responds to an `InvRequest` by invoking the
/// corresponding handlers for each command in the invoke request.
///
/// NOTE: In future, this responder should support chunking in that
/// if the reply to all the commands in the invoke request is too large to fit
/// into a single Matter message, it should send the response in multiple chunks.
///
/// The simplest strategy for chunking would be to simply - and unconditionally - send each individual
/// command response in a separate Matter message, i.e. if the invoke request contains 3 commands,
/// the responder will send 3 Matter messages, each containing a single command response.
struct InvokeResponder<'m, 'a, 'b, 'c, C> {
    matter: &'m Matter<'m>,
    req: &'a InvReq<'a>,
    invoker: HandlerInvoker<'b, 'c, C>,
}

impl<'m, 'a, 'b, 'c, C> InvokeResponder<'m, 'a, 'b, 'c, C>
where
    C: HandlerContext,
{
    /// Create a new `InvokeResponder`.
    const fn new(
        matter: &'m Matter<'m>,
        req: &'a InvReq<'a>,
        invoker: HandlerInvoker<'b, 'c, C>,
    ) -> Self {
        Self {
            matter,
            req,
            invoker,
        }
    }

    /// Respond to the invoke request by processing each command in the request
    /// and sending one or more reponses back.
    async fn respond<M>(
        &mut self,
        wb: &mut WriteBuf<'_>,
        metadata: M,
        suppress_resp: bool,
    ) -> Result<(), InteractionError>
    where
        M: Metadata,
    {
        let has_requests = self.req.inv_requests().map_err(undecodable)?.is_some();

        Self::start_reply(has_requests, suppress_resp, wb).map_err(unwritable)?;

        let accessor = self
            .invoker
            .exchange()
            .transaction_id()
            .accessor(self.matter, metadata.aux_acl_enabled())
            .map_err(request_failed)?;

        // When the Groupcast testing mode is armed for listener testing by
        // this group session's fabric, record an observation per processed
        // path (turned into `GroupcastTesting` events by the Groupcast
        // handler): a success per invoked concrete path, or - when nothing
        // was invocable at all (typically: access denied on every group
        // endpoint, or no endpoint in the group) - a single one.
        // (For invokes, `suppress_resp` is set exactly for group-addressed
        // requests - see the `respond` callers.)
        #[cfg(feature = "groups")]
        let group_testing = if suppress_resp {
            let exchange = self.invoker.exchange();

            self.matter.groupcast_testing()
                .armed(crate::groupcast::TestingOperation::Listener)
                .and_then(|mode| {
                    exchange.transaction_id().with_state(self.matter, |state| {
                            let sess = exchange.id().session(state.sessions);

                            let crate::transport::session::SessionMode::Group {
                                fab_idx,
                                group_id,
                            } = sess.get_session_mode()
                            else {
                                return Ok::<_, DmError>(None);
                            };

                            if *fab_idx != mode.fab_idx {
                                return Ok(None);
                            }

                            let src_ip = crate::groupcast::TestingObservation::addr_ip(&sess.get_peer_addr());
                            let group_id = *group_id;
                            let fab_idx = *fab_idx;
                            let dst_ip = crate::groupcast::TestingObservation::group_dst_ip(
                                state.fabrics,
                                fab_idx,
                                group_id,
                            );

                            // Without an endpoint in the group, no access is checked
                            let has_endpoints = state
                                .fabrics
                                .get(fab_idx)
                                .and_then(|fabric| fabric.groups().get(group_id))
                                .is_some_and(|entry| !entry.endpoints.is_empty());

                            Ok(Some((group_id, src_ip, dst_ip, has_endpoints)))
                        })
                        .unwrap_or(None)
                })
        } else {
            None
        };

        #[cfg(feature = "groups")]
        let mut any_invoked = false;

        let large_messages = self.invoker.exchange().supports_large_payload()?;

        for item in
            expand_invoke(metadata, self.req, &accessor, large_messages).map_err(undecodable)?
        {
            let item = item.map_err(undecodable)?;
            #[cfg_attr(not(feature = "groups"), allow(unused_variables))]
            let invoked = self
                .invoker
                .process_invoke(&item, &mut *wb)
                .await
                .map_err(request_failed)?;

            #[cfg(feature = "groups")]
            if invoked {
                any_invoked = true;

                if let (Some((group_id, src_ip, dst_ip, _)), Ok((cmd, _))) = (&group_testing, &item)
                {
                    self.matter
                        .groupcast_testing()
                        .observe(crate::groupcast::TestingObservation {
                            src_ip: *src_ip,
                            dst_ip: Some(*dst_ip),
                            group_id: Some(*group_id),
                            endpoint_id: Some(cmd.endpoint_id),
                            cluster_id: Some(cmd.cluster_id),
                            element_id: Some(cmd.cmd_id),
                            access_allowed: Some(true),
                            result: crate::groupcast::TestResult::Success,
                        });
                }
            }
        }

        #[cfg(feature = "groups")]
        if let Some((group_id, src_ip, dst_ip, has_endpoints)) = group_testing {
            if !any_invoked {
                // Nothing was invokable for this group message - report it
                // as access-denied (the dominant cause: no ACL grant covers
                // the group's endpoints). The result is still a success: it
                // is about receiving the message, which was decrypted and
                // authenticated. `FailedAuth` is for one that was not.
                // For a group without endpoints there was no access to check,
                // so `AccessAllowed` is left out.
                self.matter
                    .groupcast_testing()
                    .observe(crate::groupcast::TestingObservation {
                        src_ip,
                        dst_ip: Some(dst_ip),
                        group_id: Some(group_id),
                        endpoint_id: None,
                        cluster_id: None,
                        element_id: None,
                        access_allowed: has_endpoints.then_some(false),
                        result: crate::groupcast::TestResult::Success,
                    });
            }
        }

        if suppress_resp {
            return Ok(());
        }

        Self::end_reply(has_requests, wb).map_err(unwritable)?;

        self.invoker
            .exchange()
            .send(OpCode::InvokeResponse, wb.as_slice())
            .await?;

        Ok(())
    }

    /// Start the reply, up to and including the start of the list of responses.
    fn start_reply(
        has_requests: bool,
        suppress_resp: bool,
        wb: &mut WriteBuf<'_>,
    ) -> Result<(), TlvError> {
        wb.reset();

        wb.start_struct(&TLVTag::Anonymous)?;

        // Suppress Response -> TODO: Need to revisit this for cases where we send a command back
        wb.bool(
            &TLVTag::Context(InvRespTag::SupressResponse as u8),
            suppress_resp,
        )?;

        if has_requests {
            wb.start_array(&TLVTag::Context(InvRespTag::InvokeResponses as u8))?;
        }

        Ok(())
    }

    /// End the reply, from the end of the list of responses on.
    fn end_reply(has_requests: bool, wb: &mut WriteBuf<'_>) -> Result<(), TlvError> {
        if has_requests {
            wb.end_container()?;
        }

        end_message(wb)
    }
}
