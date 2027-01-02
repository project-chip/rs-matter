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

//! Implementation of the Matter Push AV Stream Transport cluster (0x0555).
//!
//! Lets a camera push audio/video streams to an external endpoint (e.g.
//! a cloud recorder or NVR) using CMAF/DASH over TLS, as an alternative
//! to the pull-style WebRTC transport.
//!
//! # Architecture (Pattern B1 — "Hooks")
//!
//! [`PushAvStreamHandler`] owns the spec-defined state — the
//! `CurrentConnections` table, stable connection IDs, the
//! `SupportedFormats` catalogue — and performs all spec validation
//! before delegating the side-effecting bits (open / modify / close
//! the actual outgoing TLS push) to a user-supplied
//! [`PushAvStreamHooks`] implementation.
//!
//! # Storage
//!
//! `TransportOptionsStruct` is large (11 fields including 2 nested
//! structs and 2 nullable arrays). Rather than mirror every leaf in
//! a dedicated owned type, the handler captures the request's TLV
//! bytes verbatim into a per-connection
//! [`Vec<u8, MAX_TRANSPORT_OPTIONS_BYTES>`] and replays them on
//! attribute reads / `FindTransport`. This keeps the in-memory
//! footprint predictable and faithful to whatever the controller
//! sent without round-tripping through Rust types we'd have to keep
//! in sync with codegen.
//!
//! # Const generics
//!
//! * `NC` — maximum number of concurrently allocated push connections.
//!   Spec MinLimit is 1 for any device advertising the cluster;
//!   typical values 2..=8.
//!
//! # Scope of v1
//!
//! * Validation (see [`PushAvStreamHooks`] for what is left to the
//!   application), allocation, modification, deallocation,
//!   set-status, manually-trigger, find of push transport
//!   connections.
//! * `SupportedFormats` advertises the `(ContainerFormat, IngestMethod)`
//!   pairs the device can produce.
//! * Round-trip of `TransportOptionsStruct` is byte-for-byte (raw
//!   TLV pass-through) on `CurrentConnections` reads and
//!   `FindTransport` responses.
//! * The `PushTransportBegin` / `PushTransportEnd` events the commands
//!   call for: on `ManuallyTriggerTransport`, and on `SetTransportStatus`
//!   to `Inactive`. The application reports the others - a recording
//!   starting or finishing its upload, a transmission starting on
//!   `SetTransportStatus` to `Active`, a manually triggered one ending -
//!   with [`PushAvStreamHandler::transport_started`] and
//!   [`PushAvStreamHandler::transport_stopped`].
//! * NOT in scope (left to the application via hooks):
//!   `PerZoneSensitivity` / `Metadata` features beyond echoing the
//!   client-supplied bits in stored options. The cluster declares
//!   neither feature in [`Self::CLUSTER`]; build a custom `Cluster`
//!   value if you need them.

use core::ops::RangeInclusive;

use crate::dm::FabricIndex;
use crate::dm::{
    ArrayAttributeRead, Cluster, Dataver, DmError, EndptId, EventEmitter, HandlerContext,
    InvokeContext, LifecycleOp, ReadContext, RunError,
};
use crate::im::ImStatusErrorCode;
use crate::tlv::{
    Nullable, TLVArray, TLVBuilderParent, TLVElement, TLVSequence, TLVTag, TlvError, ToTLV,
};
use crate::utils::storage::{Vec, WriteBuf};
use crate::utils::sync::blocking::{CellMutex, Mutex};
use crate::utils::sync::{MaybeSend, MaybeSendSync, Notification};
use crate::with;

#[allow(unused_imports)]
pub use crate::dm::clusters::decl::push_av_stream_transport::*;

use super::super::decl::push_av_stream_transport as decl;

/// Maximum size, in bytes, of a single connection's serialized
/// `TransportOptionsStruct`. Sized to fit the worst-case CMAF-with-CENC
/// shape (URL up to 256 chars, two CENC keys, motion zones). Increase
/// at the call site by re-sizing the [`Vec`] type if your deployment
/// pushes the limit.
pub const MAX_TRANSPORT_OPTIONS_BYTES: usize = 768;

/// The length of the URL that the specification allows.
const URL_LEN: RangeInclusive<usize> = 13..=2000;

/// One row in the `SupportedFormats` attribute.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SupportedFormat {
    pub container_format: ContainerFormatEnum,
    pub ingest_method: IngestMethodsEnum,
}

/// One row in the `CurrentConnections` attribute. Stored verbatim by
/// [`PushAvStreamHandler`].
#[derive(Debug, Clone)]
pub struct PushConnection {
    /// Stable, server-assigned ID handed back in
    /// `AllocatePushTransportResponse`.
    pub connection_id: u16,
    /// Fabric the connection belongs to (taken from the invoking
    /// command's accessing fabric — fabric-scoped per spec).
    pub fabric_index: FabricIndex,
    /// Mutable status flipped by `SetTransportStatus` /
    /// `ManuallyTriggerTransport`.
    pub status: TransportStatusEnum,
    /// Raw TLV bytes of the `TransportOptionsStruct` as received in
    /// the original `AllocatePushTransport` (or, after a successful
    /// `ModifyPushTransport`, the new options). Replayed on
    /// attribute reads.
    pub transport_options: Vec<u8, MAX_TRANSPORT_OPTIONS_BYTES>,
}

/// Static configuration for a [`PushAvStreamHandler`]. Currently just
/// the supported-formats catalogue; expand here when you need
/// per-deployment knobs.
#[derive(Debug, Clone, Copy)]
pub struct PushAvStreamConfig<'a> {
    pub supported_formats: &'a [SupportedFormat],
}

/// Application hooks.
///
/// Before it calls a hook, [`PushAvStreamHandler`] checks everything that it can tell
/// from the request and from its connections: the time of the node, the format, the URL,
/// that no stream or zone is given twice, the capacity, the fabric, and the state of the
/// connection.
///
/// What depends on the other clusters of the camera, or on the upload pipeline, is up to
/// the hook. The controller gets the status of its error, which can be a status of the
/// cluster, e.g. `Err(StatusCodeEnum::InvalidZone.into())`. Each hook lists the ones to
/// use; `FAILURE` is for anything else.
pub trait PushAvStreamHooks: MaybeSendSync {
    /// Called when a new push connection has been validated and
    /// assigned a stable ID. The implementation should provision the
    /// upload pipeline; returning `Err` aborts the allocation (the
    /// connection is NOT added to `CurrentConnections` and no ID is
    /// returned to the controller).
    ///
    /// The status codes of the cluster for what the hook has to check:
    /// - `InvalidTLSEndpoint`: the TLS endpoint is not provisioned for the fabric, or
    ///   has no client certificate
    /// - `InvalidStreamUsage`: the usage is not one of the `StreamUsagePriorities`
    /// - `InvalidZone`: a motion zone does not exist
    /// - `InvalidStream`: a video or an audio stream is not allocated
    /// - `InvalidOptions`: the segment duration is not a multiple of the key frame
    ///   interval of a video stream
    /// - `InvalidPreRollLength`: the pre-roll length is not zero, and shorter than the
    ///   key frame interval of a video stream
    ///
    /// The other ones:
    /// - `DYNAMIC_CONSTRAINT_ERROR`: more motion zones than `MaxZones`
    /// - `INVALID_IN_STATE`: the camera has to choose a stream, but none is allocated
    /// - `RESOURCE_EXHAUSTED`: there is no bandwidth left for the connection
    fn on_allocate(
        &self,
        connection_id: u16,
        fabric_index: FabricIndex,
        request: &AllocatePushTransportRequest<'_>,
    ) -> impl core::future::Future<Output = Result<(), DmError>> + MaybeSend;

    /// Called when a controller requests `DeallocatePushTransport`
    /// AND the handler has confirmed the connection exists and is
    /// owned by the accessing fabric. On `Err` the row is left in
    /// place. `BUSY`: the connection is uploading.
    fn on_deallocate(
        &self,
        _connection_id: u16,
    ) -> impl core::future::Future<Output = Result<(), DmError>> + MaybeSend {
        async { Ok(()) }
    }

    /// Called on `ModifyPushTransport`. The handler has already
    /// confirmed existence and fabric scoping; on success the stored
    /// raw options are replaced. `BUSY`: the connection is uploading. For the
    /// new options, as for [`Self::on_allocate`].
    fn on_modify(
        &self,
        _connection_id: u16,
        _request: &ModifyPushTransportRequest<'_>,
    ) -> impl core::future::Future<Output = Result<(), DmError>> + MaybeSend {
        async { Ok(()) }
    }

    /// Called on `SetTransportStatus`. `connection_id == None` means
    /// "all connections of the accessing fabric" per spec. Status is
    /// applied to the cluster table on `Ok`. The handler emits
    /// `PushTransportEnd` for the connections made `Inactive`; report the
    /// transmissions that begin on `Active` with
    /// [`PushAvStreamHandler::transport_started`].
    fn on_set_status(
        &self,
        _connection_id: Option<u16>,
        _status: TransportStatusEnum,
    ) -> impl core::future::Future<Output = Result<(), DmError>> + MaybeSend {
        async { Ok(()) }
    }

    /// Called on `ManuallyTriggerTransport` — request the upload
    /// pipeline to begin (or extend) a push. `time_control` carries
    /// the optional motion-trigger envelope; `user_defined` carries
    /// the optional opaque blob from the spec's `userDefined` field.
    /// On `Ok` the handler emits `PushTransportBegin`; report the push
    /// ending with [`PushAvStreamHandler::transport_stopped`].
    ///
    /// - `INVALID_IN_STATE`: a privacy mode of the camera forbids it
    /// - `BUSY`: the connection is already transmitting
    fn on_manually_trigger(
        &self,
        _connection_id: u16,
        _activation_reason: TriggerActivationReasonEnum,
        _time_control: Option<TransportMotionTriggerTimeControlStruct<'_>>,
        _user_defined: Option<&[u8]>,
    ) -> impl core::future::Future<Output = Result<(), DmError>> + MaybeSend {
        async { Ok(()) }
    }

    /// The number of the CMAF session connection `connection_id` uploads,
    /// for its `PushTransportBegin` / `PushTransportEnd` events.
    fn cmaf_session_number(&self, _connection_id: u16) -> Option<u64> {
        None
    }
}

impl<T> PushAvStreamHooks for &T
where
    T: PushAvStreamHooks,
{
    fn on_allocate(
        &self,
        connection_id: u16,
        fabric_index: FabricIndex,
        request: &AllocatePushTransportRequest<'_>,
    ) -> impl core::future::Future<Output = Result<(), DmError>> {
        (*self).on_allocate(connection_id, fabric_index, request)
    }

    fn on_deallocate(
        &self,
        connection_id: u16,
    ) -> impl core::future::Future<Output = Result<(), DmError>> {
        (*self).on_deallocate(connection_id)
    }

    fn on_modify(
        &self,
        connection_id: u16,
        request: &ModifyPushTransportRequest<'_>,
    ) -> impl core::future::Future<Output = Result<(), DmError>> {
        (*self).on_modify(connection_id, request)
    }

    fn on_set_status(
        &self,
        connection_id: Option<u16>,
        status: TransportStatusEnum,
    ) -> impl core::future::Future<Output = Result<(), DmError>> {
        (*self).on_set_status(connection_id, status)
    }

    fn on_manually_trigger(
        &self,
        connection_id: u16,
        activation_reason: TriggerActivationReasonEnum,
        time_control: Option<TransportMotionTriggerTimeControlStruct<'_>>,
        user_defined: Option<&[u8]>,
    ) -> impl core::future::Future<Output = Result<(), DmError>> {
        (*self).on_manually_trigger(connection_id, activation_reason, time_control, user_defined)
    }

    fn cmaf_session_number(&self, connection_id: u16) -> Option<u64> {
        (*self).cmaf_session_number(connection_id)
    }
}

struct State<const NC: usize> {
    connections: Vec<PushConnection, NC>,
    /// IDs of connections dropped because their fabric was removed, for which
    /// [`PushAvStreamHooks::on_deallocate`] is still to be called.
    removed: Vec<u16, NC>,
}

impl<const NC: usize> State<NC> {
    const fn new() -> Self {
        Self {
            connections: Vec::new(),
            removed: Vec::new(),
        }
    }
}

/// Handler for the Push AV Stream Transport cluster (0x0555).
pub struct PushAvStreamHandler<'a, H, const NC: usize>
where
    H: PushAvStreamHooks,
{
    dataver: Dataver,
    endpoint_id: EndptId,
    config: PushAvStreamConfig<'a>,
    hooks: H,
    state: Mutex<State<NC>>,
    next_id: CellMutex<u16>,
    removed_signal: Notification,
}

impl<'a, H, const NC: usize> PushAvStreamHandler<'a, H, NC>
where
    H: PushAvStreamHooks,
{
    /// Cluster metadata advertising the mandatory attribute / command
    /// set without optional features. Build a custom [`Cluster`]
    /// value via `decl::FULL_CLUSTER.with_features(...)` for
    /// `PER_ZONE_SENSITIVITY` / `METADATA`.
    pub const CLUSTER: Cluster<'static> = decl::FULL_CLUSTER
        .with_revision(2)
        .with_attrs(with!(
            required;
            AttributeId::SupportedFormats | AttributeId::CurrentConnections
        ))
        .with_cmds(with!(
            decl::CommandId::AllocatePushTransport
                | decl::CommandId::DeallocatePushTransport
                | decl::CommandId::ModifyPushTransport
                | decl::CommandId::SetTransportStatus
                | decl::CommandId::ManuallyTriggerTransport
                | decl::CommandId::FindTransport
        ));

    /// Construct a new handler.
    pub const fn new(
        dataver: Dataver,
        endpoint_id: EndptId,
        config: PushAvStreamConfig<'a>,
        hooks: H,
    ) -> Self {
        Self {
            dataver,
            endpoint_id,
            config,
            hooks,
            state: Mutex::new(State::new()),
            next_id: CellMutex::new(1),
            removed_signal: Notification::new(),
        }
    }

    /// Wrap in the generic async adaptor for registration with a
    /// `rs-matter` `Node`.
    pub const fn adapt(self) -> decl::HandlerAsyncAdaptor<Self> {
        decl::HandlerAsyncAdaptor(self)
    }

    /// Endpoint this handler is mounted on.
    pub const fn endpoint_id(&self) -> EndptId {
        self.endpoint_id
    }

    /// Snapshot the current connections. Useful for diagnostics.
    pub fn connections(&self) -> Vec<PushConnection, NC> {
        self.state.lock(|state| state.connections.clone())
    }

    /// Report that connection `connection_id` began pushing a recording or
    /// a transmission, as triggered by `trigger_type` (`activation_reason`:
    /// why, if by `Command`): the `PushTransportBegin` event, through
    /// `emitter` (typically the `InteractionModel`). `cmaf_session_number`
    /// is that of the CMAF session uploaded.
    pub fn transport_started(
        &self,
        emitter: impl EventEmitter,
        connection_id: u16,
        trigger_type: TransportTriggerTypeEnum,
        activation_reason: Option<TriggerActivationReasonEnum>,
        cmaf_session_number: Option<u64>,
    ) -> Result<(), DmError> {
        let container = self.container_type(connection_id)?;

        let emitted = PushTransportBegin::emit_for(emitter, self.endpoint_id, |event| {
            event
                .connection_id(connection_id)?
                .trigger_type(trigger_type)?
                .activation_reason(activation_reason)?
                .container_type(Some(container))?
                .cmaf_session_number(cmaf_session_number)?
                .end()
        });

        if let Err(e) = emitted {
            warn!("Failed to emit PushTransportBegin: {:?}", e);
        }

        Ok(())
    }

    /// Report that connection `connection_id` finished pushing a recording
    /// or a transmission: the `PushTransportEnd` event, through `emitter`
    /// (typically the `InteractionModel`). `cmaf_session_number` is that of
    /// the CMAF session uploaded.
    pub fn transport_stopped(
        &self,
        emitter: impl EventEmitter,
        connection_id: u16,
        cmaf_session_number: Option<u64>,
    ) -> Result<(), DmError> {
        let container = self.container_type(connection_id)?;

        let emitted = PushTransportEnd::emit_for(emitter, self.endpoint_id, |event| {
            event
                .connection_id(connection_id)?
                .container_type(Some(container))?
                .cmaf_session_number(cmaf_session_number)?
                .end()
        });

        if let Err(e) = emitted {
            warn!("Failed to emit PushTransportEnd: {:?}", e);
        }

        Ok(())
    }

    /// The container connection `connection_id` pushes, as its transport
    /// options say.
    fn container_type(&self, connection_id: u16) -> Result<ContainerFormatEnum, DmError> {
        self.state.lock(|state| {
            let connection = state
                .connections
                .iter()
                .find(|c| c.connection_id == connection_id)
                .ok_or(ImStatusErrorCode::NotFound)?;

            Ok(
                TransportOptionsStruct::new(TLVElement::new(&connection.transport_options))
                    .container_options()?
                    .container_type()?,
            )
        })
    }

    /// Drop the connections owned by `fab_idx` and queue them for
    /// [`PushAvStreamHooks::on_deallocate`], which is called from the
    /// handler's `run` task. Returns `true` if any connection was dropped.
    fn remove_fabric_connections(&self, fab_idx: FabricIndex) -> bool {
        let removed = self.state.lock(|state| {
            let state = &mut *state;

            let before = state.connections.len();

            for c in state
                .connections
                .iter()
                .filter(|c| c.fabric_index == fab_idx)
            {
                if state.removed.push(c.connection_id).is_err() {
                    warn!(
                        "push_av_stream: no room to queue the deallocation of connection {}",
                        c.connection_id
                    );
                }
            }

            state.connections.retain(|c| c.fabric_index != fab_idx);

            before != state.connections.len()
        });

        if removed {
            self.removed_signal.notify();
        }

        removed
    }

    /// Set the status of the `fab_idx` connections - all, or the one with
    /// `connection_id`; the ones it changed.
    fn set_status(
        &self,
        fab_idx: FabricIndex,
        connection_id: Option<u16>,
        status: TransportStatusEnum,
    ) -> Vec<u16, NC> {
        self.state.lock(|state| {
            let mut changed = Vec::new();

            for c in state.connections.iter_mut().filter(|c| {
                c.fabric_index == fab_idx
                    && connection_id.is_none_or(|id| id == c.connection_id)
                    && c.status != status
            }) {
                c.status = status;
                let _ = changed.push(c.connection_id);
            }

            changed
        })
    }

    /// Call [`PushAvStreamHooks::on_deallocate`] for the connections dropped
    /// on fabric removal.
    async fn deallocate_removed_connections(&self) {
        while let Some(connection_id) = self.state.lock(|state| state.removed.pop()) {
            if let Err(err) = self.hooks.on_deallocate(connection_id).await {
                warn!(
                    "push_av_stream: on_deallocate({}) failed after fabric removal: {:?}",
                    connection_id, err
                );
            }
        }
    }

    /// Allocate the next free `connection_id` (wraps to 1 on `u16`
    /// overflow).
    fn alloc_id(&self) -> u16 {
        self.next_id.lock(|next_id| {
            let mut id = *next_id;
            if id == 0 {
                id = 1;
            }
            *next_id = id.wrapping_add(1).max(1);
            id
        })
    }

    /// Check the options of a request, as far as the handler can tell.
    /// See [`PushAvStreamHooks`] for what it leaves to the hooks.
    fn check_options(&self, options: &TransportOptionsStruct<'_>) -> Result<(), DmError> {
        let url = options.url()?;
        if !URL_LEN.contains(&url.len()) {
            return Err(ImStatusErrorCode::ConstraintError.into());
        }

        let container_format = options.container_options()?.container_type()?;
        let ingest_method = options.ingest_method()?;
        if !self.config.supported_formats.iter().any(|format| {
            format.container_format == container_format && format.ingest_method == ingest_method
        }) {
            return Err(StatusCodeEnum::InvalidCombination.into());
        }

        if !is_upload_url(url) {
            return Err(StatusCodeEnum::InvalidURL.into());
        }

        if let Some(zones) = options
            .trigger_options()?
            .motion_zones()?
            .and_then(Nullable::into_option)
        {
            if any_two(|| zones.iter(), |a, b| Ok(a.zone()? == b.zone()?))? {
                return Err(ImStatusErrorCode::AlreadyExists.into());
            }
        }

        check_streams(options)
    }

    /// Capture `options` (a request-side `TransportOptionsStruct`)
    /// into a fresh raw-TLV buffer.
    fn capture_options(
        &self,
        options: &TransportOptionsStruct<'_>,
    ) -> Result<Vec<u8, MAX_TRANSPORT_OPTIONS_BYTES>, DmError> {
        let mut buf = [0u8; MAX_TRANSPORT_OPTIONS_BYTES];
        let mut wb = WriteBuf::new(&mut buf);
        options.to_tlv(&TLVTag::Anonymous, &mut wb)?;
        let bytes = wb.as_slice();
        // The options go back to the peers as they are, so all of their
        // elements must read, e.g. their strings must be valid UTF-8
        for tlv in TLVSequence(bytes).tlv_iter() {
            tlv.map_err(|_| ImStatusErrorCode::InvalidCommand)?;
        }
        let mut stored: Vec<u8, MAX_TRANSPORT_OPTIONS_BYTES> = Vec::new();
        stored
            .extend_from_slice(bytes)
            .map_err(|_| ImStatusErrorCode::ResourceExhausted)?;
        Ok(stored)
    }
}

impl<'a, H, const NC: usize> ClusterAsyncHandler for PushAvStreamHandler<'a, H, NC>
where
    H: PushAvStreamHooks,
{
    const CLUSTER: Cluster<'static> = Self::CLUSTER;

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn lifecycle(&self, ctx: impl HandlerContext, op: LifecycleOp) -> Result<(), DmError> {
        if let LifecycleOp::FabricRemoval { fab_idx } = op {
            if self.remove_fabric_connections(fab_idx.get()) {
                ctx.notify_attr_changed(
                    self.endpoint_id,
                    Self::CLUSTER.id,
                    AttributeId::CurrentConnections as _,
                );
            }
        }

        Ok(())
    }

    async fn run(&self, _ctx: impl HandlerContext) -> Result<(), RunError> {
        // Tell the hooks about the connections dropped on fabric removal. This
        // is done here because `lifecycle` is synchronous and the hooks are not.
        loop {
            self.removed_signal.wait().await;
            self.deallocate_removed_connections().await;
        }
    }

    // ----- Attributes -----

    async fn supported_formats<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<
            SupportedFormatStructArrayBuilder<P>,
            SupportedFormatStructBuilder<P>,
        >,
    ) -> Result<P, DmError> {
        match builder {
            ArrayAttributeRead::ReadAll(mut b) => {
                for f in self.config.supported_formats {
                    b = write_supported_format(b.push()?, f)?;
                }
                Ok(b.end()?)
            }
            ArrayAttributeRead::ReadOne(idx, b) => {
                let Some(f) = self.config.supported_formats.get(idx as usize) else {
                    return Err(ImStatusErrorCode::ConstraintError.into());
                };
                write_supported_format(b, f)
            }
            ArrayAttributeRead::ReadNone(b) => Ok(b.end()?),
        }
    }

    async fn current_connections<P: TLVBuilderParent>(
        &self,
        ctx: impl ReadContext,
        builder: ArrayAttributeRead<
            TransportConfigurationStructArrayBuilder<P>,
            TransportConfigurationStructBuilder<P>,
        >,
    ) -> Result<P, DmError> {
        let attr = ctx.attr();
        let mut snapshot: Vec<PushConnection, NC> = Vec::new();
        self.state.lock(|state| {
            for c in state.connections.iter() {
                if !attr.fab_filter || c.fabric_index == attr.fab_idx {
                    let _ = snapshot.push(c.clone());
                }
            }
        });

        match builder {
            ArrayAttributeRead::ReadAll(mut b) => {
                for c in snapshot.iter() {
                    b = write_connection(b.push()?, c)?;
                }
                Ok(b.end()?)
            }
            ArrayAttributeRead::ReadOne(idx, b) => {
                let Some(c) = snapshot.get(idx as usize) else {
                    return Err(ImStatusErrorCode::ConstraintError.into());
                };
                write_connection(b, c)
            }
            ArrayAttributeRead::ReadNone(b) => Ok(b.end()?),
        }
    }

    // ----- Commands -----

    async fn handle_allocate_push_transport<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: AllocatePushTransportRequest<'_>,
        response: AllocatePushTransportResponseBuilder<P>,
    ) -> Result<P, DmError> {
        let cmd = ctx.cmd();
        let fab_idx = cmd.fab_idx;

        let options = request.transport_options()?;

        check_time(&ctx)?;

        // Capture raw options before crossing the await boundary so
        // we don't re-borrow the request after the hook returns. It
        // also limits their size, and with it the work of the checks.
        let stored_options = self.capture_options(&options)?;
        self.check_options(&options)?;

        // Capacity.
        let full = self.state.lock(|state| state.connections.len() >= NC);
        if full {
            return Err(ImStatusErrorCode::ResourceExhausted.into());
        }

        let connection_id = self.alloc_id();
        self.hooks
            .on_allocate(connection_id, fab_idx, &request)
            .await?;

        let pushed = self.state.lock(|state| {
            state
                .connections
                .push(PushConnection {
                    connection_id,
                    fabric_index: fab_idx,
                    status: TransportStatusEnum::Inactive,
                    transport_options: stored_options,
                })
                .is_ok()
        });
        if !pushed {
            let _ = self.hooks.on_deallocate(connection_id).await;
            return Err(ImStatusErrorCode::ResourceExhausted.into());
        }
        ctx.notify_own_attr_changed(AttributeId::CurrentConnections as _);

        // Build the response: echo the just-stored connection.
        let snapshot = self
            .state
            .lock(|state| state.connections.last().cloned())
            .ok_or(ImStatusErrorCode::Failure)?;
        let cfg = response.transport_configuration()?;
        Ok(write_connection(cfg, &snapshot)?.end()?)
    }

    async fn handle_deallocate_push_transport(
        &self,
        ctx: impl InvokeContext,
        request: DeallocatePushTransportRequest<'_>,
    ) -> Result<(), DmError> {
        let cmd = ctx.cmd();
        let fab_idx = cmd.fab_idx;
        let connection_id = request.connection_id()?;

        let exists = self.state.lock(|state| {
            state
                .connections
                .iter()
                .any(|c| c.connection_id == connection_id && c.fabric_index == fab_idx)
        });
        if !exists {
            return Err(ImStatusErrorCode::NotFound.into());
        }

        self.hooks.on_deallocate(connection_id).await?;

        self.state.lock(|state| {
            state
                .connections
                .retain(|c| !(c.connection_id == connection_id && c.fabric_index == fab_idx));
        });
        ctx.notify_own_attr_changed(AttributeId::CurrentConnections as _);
        Ok(())
    }

    async fn handle_modify_push_transport(
        &self,
        ctx: impl InvokeContext,
        request: ModifyPushTransportRequest<'_>,
    ) -> Result<(), DmError> {
        let cmd = ctx.cmd();
        let fab_idx = cmd.fab_idx;
        let connection_id = request.connection_id()?;
        let options = request.transport_options()?;

        check_time(&ctx)?;

        let exists = self.state.lock(|state| {
            state
                .connections
                .iter()
                .any(|c| c.connection_id == connection_id && c.fabric_index == fab_idx)
        });
        if !exists {
            return Err(ImStatusErrorCode::NotFound.into());
        }

        // The checks come second: see `handle_allocate_push_transport`
        let stored_options = self.capture_options(&options)?;
        self.check_options(&options)?;

        self.hooks.on_modify(connection_id, &request).await?;

        self.state.lock(|state| {
            if let Some(row) = state
                .connections
                .iter_mut()
                .find(|c| c.connection_id == connection_id && c.fabric_index == fab_idx)
            {
                row.transport_options = stored_options;
            }
        });
        ctx.notify_own_attr_changed(AttributeId::CurrentConnections as _);
        Ok(())
    }

    async fn handle_set_transport_status(
        &self,
        ctx: impl InvokeContext,
        request: SetTransportStatusRequest<'_>,
    ) -> Result<(), DmError> {
        let cmd = ctx.cmd();
        let fab_idx = cmd.fab_idx;
        let connection_id = request.connection_id()?.into_option();
        let status = request.transport_status()?;

        if status == TransportStatusEnum::Active {
            check_time(&ctx)?;
        }

        // If a specific connection is targeted, validate existence + ownership.
        if let Some(id) = connection_id {
            let owned = self.state.lock(|state| {
                state
                    .connections
                    .iter()
                    .any(|c| c.connection_id == id && c.fabric_index == fab_idx)
            });
            if !owned {
                return Err(ImStatusErrorCode::NotFound.into());
            }
        }

        self.hooks.on_set_status(connection_id, status).await?;

        let changed = self.set_status(fab_idx, connection_id, status);
        ctx.notify_own_attr_changed(AttributeId::CurrentConnections as _);

        // Made inactive, their pushes end.
        if status == TransportStatusEnum::Inactive {
            for id in changed {
                let cmaf_session = self.hooks.cmaf_session_number(id);
                if let Err(e) = self.transport_stopped(&ctx, id, cmaf_session) {
                    warn!("Failed to emit PushTransportEnd: {:?}", e);
                }
            }
        }

        Ok(())
    }

    async fn handle_manually_trigger_transport(
        &self,
        ctx: impl InvokeContext,
        request: ManuallyTriggerTransportRequest<'_>,
    ) -> Result<(), DmError> {
        let cmd = ctx.cmd();
        let fab_idx = cmd.fab_idx;
        let connection_id = request.connection_id()?;
        let reason = request.activation_reason()?;
        let time_control = request.time_control()?;
        let user_defined = request.user_defined()?;

        check_time(&ctx)?;

        let (status, trigger_type) = self.state.lock(|state| {
            let connection = state
                .connections
                .iter()
                .find(|c| c.connection_id == connection_id && c.fabric_index == fab_idx)
                .ok_or(ImStatusErrorCode::NotFound)?;

            let options =
                TransportOptionsStruct::new(TLVElement::new(&connection.transport_options));

            Ok::<_, DmError>((
                connection.status,
                options.trigger_options()?.trigger_type()?,
            ))
        })?;

        if status == TransportStatusEnum::Inactive {
            return Err(StatusCodeEnum::InvalidTransportStatus.into());
        }

        match trigger_type {
            TransportTriggerTypeEnum::Continuous => {
                return Err(StatusCodeEnum::InvalidTriggerType.into());
            }
            // Only a motion trigger has a time control of its own
            TransportTriggerTypeEnum::Command if time_control.is_none() => {
                return Err(ImStatusErrorCode::DynamicConstraintError.into());
            }
            _ => (),
        }

        self.hooks
            .on_manually_trigger(
                connection_id,
                reason,
                time_control,
                user_defined.map(|s| s.0),
            )
            .await?;

        let cmaf_session = self.hooks.cmaf_session_number(connection_id);
        let started = self.transport_started(
            &ctx,
            connection_id,
            TransportTriggerTypeEnum::Command,
            Some(reason),
            cmaf_session,
        );
        if let Err(e) = started {
            warn!("Failed to emit PushTransportBegin: {:?}", e);
        }

        Ok(())
    }

    async fn handle_find_transport<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: FindTransportRequest<'_>,
        response: FindTransportResponseBuilder<P>,
    ) -> Result<P, DmError> {
        let cmd = ctx.cmd();
        let fab_idx = cmd.fab_idx;
        let connection_id = request.connection_id()?.into_option();

        // Snapshot matching rows.
        let mut snapshot: Vec<PushConnection, NC> = Vec::new();
        self.state.lock(|state| {
            for c in state.connections.iter() {
                if c.fabric_index != fab_idx {
                    continue;
                }
                if let Some(id) = connection_id {
                    if c.connection_id != id {
                        continue;
                    }
                }
                let _ = snapshot.push(c.clone());
            }
        });

        // Spec: NOT_FOUND if no matching transport.
        if snapshot.is_empty() {
            return Err(ImStatusErrorCode::NotFound.into());
        }

        let mut arr = response.transport_configurations()?;
        for c in snapshot.iter() {
            arr = write_connection(arr.push()?, c)?;
        }
        Ok(arr.end()?.end()?)
    }
}

/// The time of the events and of the uploads must be known.
fn check_time(ctx: &impl HandlerContext) -> Result<(), DmError> {
    if ctx.utc_time().reliable().is_none() {
        return Err(StatusCodeEnum::InvalidTime.into());
    }

    Ok(())
}

/// Whether `url` can be the base of the URLs that the segments are uploaded to: `https`,
/// with a host, without a query or a fragment, and with a `/` at its end.
fn is_upload_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };

    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);

    // `?` and `#` are not among these
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~%:/[]@!$&'()*+,;=".contains(&b);

    scheme.eq_ignore_ascii_case("https")
        && !host.is_empty()
        && !host.starts_with(':')
        && rest.ends_with('/')
        && rest.bytes().all(allowed)
}

/// Check that there is a stream, and that no two of them have the same name or ID.
fn check_streams(options: &TransportOptionsStruct<'_>) -> Result<(), DmError> {
    let video = options.video_streams()?;
    let audio = options.audio_streams()?;

    // How the clients of revision 1 of the cluster give the streams
    if options.video_stream_id()?.is_some() || options.audio_stream_id()?.is_some() {
        return if video.is_some() || audio.is_some() {
            Err(ImStatusErrorCode::InvalidCommand.into())
        } else {
            Ok(())
        };
    }

    let video_streams = || video.iter().flat_map(TLVArray::iter);
    let audio_streams = || audio.iter().flat_map(TLVArray::iter);

    if video_streams().next().is_none() && audio_streams().next().is_none() {
        return Err(StatusCodeEnum::InvalidStream.into());
    }

    let mut duplicate = any_two(video_streams, |a, b| {
        Ok(a.video_stream_name()? == b.video_stream_name()?
            || a.video_stream_id()? == b.video_stream_id()?)
    })? || any_two(audio_streams, |a, b| {
        Ok(a.audio_stream_name()? == b.audio_stream_name()?
            || a.audio_stream_id()? == b.audio_stream_id()?)
    })?;

    // The names are those of the tracks, so a video and an audio stream cannot share one
    for audio in audio_streams() {
        let audio = audio?;

        for video in video_streams() {
            duplicate |= audio.audio_stream_name()? == video?.video_stream_name()?;
        }
    }

    if duplicate {
        return Err(StatusCodeEnum::DuplicateStreamValues.into());
    }

    Ok(())
}

/// Whether any two of the `items` are the `same`.
fn any_two<T, I>(
    items: impl Fn() -> I,
    same: impl Fn(&T, &T) -> Result<bool, TlvError>,
) -> Result<bool, TlvError>
where
    I: Iterator<Item = Result<T, TlvError>>,
{
    for (index, a) in items().enumerate() {
        let a = a?;

        for b in items().skip(index + 1) {
            if same(&a, &b?)? {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn write_supported_format<P: TLVBuilderParent>(
    builder: SupportedFormatStructBuilder<P>,
    f: &SupportedFormat,
) -> Result<P, DmError> {
    Ok(builder
        .container_format(f.container_format)?
        .ingest_method(f.ingest_method)?
        .end()?)
}

/// Replay a stored [`PushConnection`] into a
/// `TransportConfigurationStructBuilder<P>`.
///
/// Slot 0 (`connection_id`) and slot 1 (`transport_status`) are
/// written via the typed builder; slot 2 (`transport_options`,
/// optional) is sidestepped via `OptionalBuilder::none()` and
/// the stored raw TLV bytes are spliced in directly under
/// `Context(2)` — this lets us round-trip arbitrarily complex
/// `TransportOptionsStruct` values without reconstructing every
/// nested struct field-by-field.
fn write_connection<P: TLVBuilderParent>(
    builder: TransportConfigurationStructBuilder<P>,
    c: &PushConnection,
) -> Result<P, DmError> {
    let b = builder
        .connection_id(c.connection_id)?
        .transport_status(c.status)?;
    // Skip the typed builder for slot 2 and write the raw stored TLV
    // directly under Context(2). The const-generic state advances to
    // 254 either way, preserving slot ordering for `fabric_index`.
    let mut b = b.transport_options()?.none();
    if !c.transport_options.is_empty() {
        let element = TLVElement::new(c.transport_options.as_slice());
        element.to_tlv(&TLVTag::Context(2), b.writer())?;
    }
    Ok(b.fabric_index(Some(c.fabric_index))?.end()?)
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;

    use super::*;

    /// Records the connections the handler deallocates.
    struct RecordingHooks {
        deallocated: RefCell<Vec<u16, 4>>,
    }

    impl PushAvStreamHooks for RecordingHooks {
        async fn on_allocate(
            &self,
            _connection_id: u16,
            _fabric_index: FabricIndex,
            _request: &AllocatePushTransportRequest<'_>,
        ) -> Result<(), DmError> {
            Ok(())
        }

        async fn on_deallocate(&self, connection_id: u16) -> Result<(), DmError> {
            unwrap!(self.deallocated.borrow_mut().push(connection_id));
            Ok(())
        }
    }

    fn connection(connection_id: u16, fabric_index: FabricIndex) -> PushConnection {
        PushConnection {
            connection_id,
            fabric_index,
            status: TransportStatusEnum::Active,
            transport_options: Vec::new(),
        }
    }

    #[test]
    fn fabric_removal_drops_and_deallocates_its_connections() {
        let handler = PushAvStreamHandler::<_, 4>::new(
            Dataver::new(1),
            1,
            PushAvStreamConfig {
                supported_formats: &[],
            },
            RecordingHooks {
                deallocated: RefCell::new(Vec::new()),
            },
        );

        handler.state.lock(|state| {
            for c in [connection(1, 1), connection(2, 2), connection(3, 1)] {
                unwrap!(state.connections.push(c));
            }
        });

        assert!(handler.remove_fabric_connections(1));
        assert!(!handler.remove_fabric_connections(1));

        let remaining: std::vec::Vec<_> = handler
            .connections()
            .iter()
            .map(|c| c.connection_id)
            .collect();
        assert_eq!(remaining, [2]);

        futures_lite::future::block_on(handler.deallocate_removed_connections());

        let mut deallocated = handler.hooks.deallocated.borrow().clone();
        deallocated.sort_unstable();
        assert_eq!(deallocated.as_slice(), [1, 3]);
    }

    #[test]
    fn only_status_changes_are_reported() {
        let handler = PushAvStreamHandler::<_, 4>::new(
            Dataver::new(1),
            1,
            PushAvStreamConfig {
                supported_formats: &[],
            },
            RecordingHooks {
                deallocated: RefCell::new(Vec::new()),
            },
        );

        handler.state.lock(|state| {
            for c in [connection(1, 1), connection(2, 2), connection(3, 1)] {
                unwrap!(state.connections.push(c));
            }
        });

        let inactive = TransportStatusEnum::Inactive;
        assert_eq!(handler.set_status(1, Some(3), inactive).as_slice(), [3]);
        // Already inactive: not again.
        assert_eq!(handler.set_status(1, None, inactive).as_slice(), [1]);
        assert!(handler.set_status(1, None, inactive).is_empty());
        assert_eq!(
            handler
                .set_status(1, Some(1), TransportStatusEnum::Active)
                .as_slice(),
            [1]
        );
    }

    #[test]
    fn upload_urls() {
        for url in [
            "https://ingest.example.com/",
            "HTTPS://user@[2001:db8::1]:8443/a%20b/c/",
            "https://ingest.example.com/@/",
        ] {
            assert!(is_upload_url(url), "{url}");
        }

        for url in [
            "http://ingest.example.com/",
            "ingest.example.com/path/",
            "https://ingest.example.com",
            "https://ingest.example.com/path",
            "https:///path/",
            "https://:8443/path/",
            "https://@/",
            "https://user@/path/",
            "https://user@:8443/path/",
            "https://ingest.example.com/?a=/",
            "https://ingest.example.com/#a/",
            "https://ingest.example.com/a b/",
            "https://ingest.example.com/\u{e9}/",
        ] {
            assert!(!is_upload_url(url), "{url}");
        }
    }

    #[test]
    fn options_with_invalid_utf8_are_not_stored() {
        use crate::tlv::{TLVValueType, TLVWrite};

        let handler = PushAvStreamHandler::<_, 4>::new(
            Dataver::new(1),
            1,
            PushAvStreamConfig {
                supported_formats: &[],
            },
            RecordingHooks {
                deallocated: RefCell::new(Vec::new()),
            },
        );

        // Transport options with a CMAF track name
        let options = |track_name: &[u8]| {
            let mut buf = [0; 32];
            let mut wb = WriteBuf::new(&mut buf);
            unwrap!(wb.start_struct(&TLVTag::Anonymous));
            unwrap!(wb.start_struct(&TLVTag::Context(7)));
            unwrap!(wb.start_struct(&TLVTag::Context(1)));
            unwrap!(wb.raw_value(
                &TLVTag::Context(4),
                TLVValueType::Utf8l,
                &[track_name.len() as u8]
            ));
            unwrap!(wb.write_raw_data(track_name.iter().copied()));
            unwrap!(wb.end_container());
            unwrap!(wb.end_container());
            unwrap!(wb.end_container());

            handler
                .capture_options(&TransportOptionsStruct::new(TLVElement::new(wb.as_slice())))
                .map(|_| ())
                .map_err(|err| err.code())
        };

        assert_eq!(options(b"main"), Ok(()));
        assert_eq!(
            options(&[0x93, 0x9e, b'i', b'n']),
            Err(ImStatusErrorCode::InvalidCommand.into())
        );
    }

    #[test]
    fn reported_pushes_are_events_of_their_container() {
        use crate::dm::clusters::app::test_util::RecordingEvents;
        use crate::tlv::TLVWrite;

        let handler = PushAvStreamHandler::<_, 4>::new(
            Dataver::new(1),
            1,
            PushAvStreamConfig {
                supported_formats: &[],
            },
            RecordingHooks {
                deallocated: RefCell::new(Vec::new()),
            },
        );

        // Transport options with a CMAF container.
        let mut buf = [0; 16];
        let mut wb = WriteBuf::new(&mut buf);
        unwrap!(wb.start_struct(&TLVTag::Anonymous));
        unwrap!(wb.start_struct(&TLVTag::Context(7)));
        unwrap!(wb.u8(&TLVTag::Context(0), ContainerFormatEnum::CMAF as u8));
        unwrap!(wb.end_container());
        unwrap!(wb.end_container());
        let mut c = connection(1, 1);
        unwrap!(c.transport_options.extend_from_slice(wb.as_slice()));
        handler
            .state
            .lock(|state| unwrap!(state.connections.push(c)));

        let events = RecordingEvents::default();
        unwrap!(handler.transport_started(
            &events,
            1,
            TransportTriggerTypeEnum::Motion,
            None,
            Some(42)
        ));
        unwrap!(handler.transport_stopped(&events, 1, Some(42)));
        assert!(handler.transport_stopped(&events, 2, None).is_err());

        events.with_events(|emitted| {
            assert_eq!(emitted.len(), 2);

            let begin = unwrap!(emitted[0].data.structure());
            assert_eq!(
                emitted[0].path.event,
                Some(EventId::PushTransportBegin as u32)
            );
            assert_eq!(unwrap!(unwrap!(begin.ctx(0)).u16()), 1);
            assert_eq!(
                unwrap!(unwrap!(begin.ctx(1)).u8()),
                TransportTriggerTypeEnum::Motion as u8
            );
            assert!(begin.ctx(2).is_err());
            assert_eq!(
                unwrap!(unwrap!(begin.ctx(3)).u8()),
                ContainerFormatEnum::CMAF as u8
            );
            assert_eq!(unwrap!(unwrap!(begin.ctx(4)).u64()), 42);

            let end = unwrap!(emitted[1].data.structure());
            assert_eq!(
                emitted[1].path.event,
                Some(EventId::PushTransportEnd as u32)
            );
            assert_eq!(unwrap!(unwrap!(end.ctx(0)).u16()), 1);
            assert_eq!(unwrap!(unwrap!(end.ctx(2)).u64()), 42);
        });
    }
}
