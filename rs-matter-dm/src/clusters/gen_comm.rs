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

//! This module contains the implementation of the General Commissioning cluster and its handler.

use core::fmt::Debug;

use crate::basic_info::RegulatoryLocationType;
use crate::clusters::basic_info::random_setting;
use crate::dm::{
    Cluster, Dataver, DmError, HandlerContext, InvokeContext, LifecycleOp, OperationContext,
    ReadContext, WriteContext,
};
use crate::error::{Error, ErrorCode};
use crate::fabric::FabricPersist;
use crate::failsafe::{FailSafe, FailSafeError, FailSafeErrorCode};
use crate::im::ImStatusErrorCode;
use crate::persist::{Persist, PersistError};
use crate::sc::pase::MAX_COMM_WINDOW_TIMEOUT_SECS;
use crate::tlv::{Nullable, Octets, OctetsBuilder, TLVBuilderParent, TlvError};
use crate::transport::session::SessionMode;
use crate::utils::sync::MaybeSendSync;
use crate::{except, with, Matter, MatterState};
use rs_matter_node::Transaction as _;

pub use crate::dm::clusters::decl::general_commissioning::*;

/// The failure of a command that its cluster answers either with a status code of
/// its own, `S`, or with an IM status.
pub(crate) enum CmdError<S> {
    /// Answer with this status code of the cluster.
    Status(S),
    /// Fail the command with this error.
    Other(DmError),
}

impl<S> CmdError<S> {
    /// The status code to answer `result` with, where `ok` stands for success, or
    /// the error to fail the command with.
    pub(crate) fn status(result: Result<(), Self>, ok: S) -> Result<S, DmError> {
        match result {
            Ok(()) => Ok(ok),
            Err(Self::Status(status)) => Ok(status),
            Err(Self::Other(err)) => Err(err),
        }
    }
}

impl<S> From<DmError> for CmdError<S> {
    fn from(err: DmError) -> Self {
        Self::Other(err)
    }
}

impl<S> From<TlvError> for CmdError<S> {
    rs_matter_utils::__error_track_caller! {
        fn from(err: TlvError) -> Self {
            Self::Other(err.into())
        }
    }
}

impl<S> From<PersistError> for CmdError<S> {
    rs_matter_utils::__error_track_caller! {
        fn from(err: PersistError) -> Self {
            Self::Other(err.into())
        }
    }
}

// TODO: Remove together with the legacy `Error`
impl<S> From<Error> for CmdError<S> {
    rs_matter_utils::__error_track_caller! {
        fn from(err: Error) -> Self {
            Self::Other(err.into())
        }
    }
}

impl From<FailSafeError> for CmdError<CommissioningErrorEnum> {
    rs_matter_utils::__error_track_caller! {
        fn from(err: FailSafeError) -> Self {
            match err.code() {
                FailSafeErrorCode::Busy | FailSafeErrorCode::ArmedForOtherFabric => {
                    Self::Status(CommissioningErrorEnum::BusyWithOtherAdmin)
                }
                FailSafeErrorCode::InvalidAuthentication => {
                    Self::Status(CommissioningErrorEnum::InvalidAuthentication)
                }
                FailSafeErrorCode::FailSafeRequired => {
                    Self::Status(CommissioningErrorEnum::NoFailSafe)
                }
                _ => Self::Other(err.into()),
            }
        }
    }
}

/// A trait indicating the commissioning policy supported by `rs-matter`.
/// (i.e. co-existence of the BLE/BTP network and the operational network during commissioning).
pub trait CommPolicy: MaybeSendSync {
    /// Return true if the device supports concurrent connection
    /// (i.e. co-existence of the BLE/BTP network and the operational network during commissioning).
    fn concurrent_connection_supported(&self) -> bool;

    /// Return the expiry length of the fail-safe in seconds.
    fn failsafe_expiry_len_secs(&self) -> u16;

    /// Return the maximum cumulative fail-safe time in seconds.
    fn failsafe_max_cml_secs(&self) -> u16;

    /// Return the location capability of the device.
    fn location_cap(&self) -> RegulatoryLocationTypeEnum;

    /// Return true if the stored networks should be removed once the last fabric is removed.
    ///
    /// The default implementation returns `true`, as the Matter Core spec requires
    /// all data created since commissioning to be removed with the last fabric.
    fn remove_networks_on_last_fabric(&self) -> bool {
        true
    }

    /// Return true if a basic commissioning window should be opened once the last fabric
    /// is removed, so that the device can be commissioned again without a restart.
    ///
    /// With non-concurrent commissioning, the radio is then handed back to BLE at once,
    /// so the response to `RemoveFabric` might not reach the administrator.
    ///
    /// The default implementation returns `false`.
    fn open_comm_window_on_last_fabric(&self) -> bool {
        false
    }
}

impl<T> CommPolicy for &T
where
    T: CommPolicy,
{
    fn concurrent_connection_supported(&self) -> bool {
        (*self).concurrent_connection_supported()
    }

    fn failsafe_expiry_len_secs(&self) -> u16 {
        (*self).failsafe_expiry_len_secs()
    }

    fn failsafe_max_cml_secs(&self) -> u16 {
        (*self).failsafe_max_cml_secs()
    }

    fn location_cap(&self) -> RegulatoryLocationTypeEnum {
        (*self).location_cap()
    }

    fn remove_networks_on_last_fabric(&self) -> bool {
        (*self).remove_networks_on_last_fabric()
    }

    fn open_comm_window_on_last_fabric(&self) -> bool {
        (*self).open_comm_window_on_last_fabric()
    }
}

impl CommPolicy for bool {
    fn concurrent_connection_supported(&self) -> bool {
        *self
    }

    fn failsafe_expiry_len_secs(&self) -> u16 {
        120
    }

    fn failsafe_max_cml_secs(&self) -> u16 {
        // Aligned with the Matter reference SDK example implementations and
        // with `MAX_COMM_WINDOW_TIMEOUT_SECS` in `sc::pase`. Some Python tests
        // (e.g. TC_ACL_2_9) read this attribute and reuse it as the
        // `commissioning_timeout` for `OpenCommissioningWindow`, which the spec
        // bounds at [180, 900] seconds; reporting 900 keeps such tests within
        // the valid range while still being a reasonable upper bound.
        MAX_COMM_WINDOW_TIMEOUT_SECS
    }

    fn location_cap(&self) -> RegulatoryLocationTypeEnum {
        RegulatoryLocationTypeEnum::IndoorOutdoor
    }
}

/// The system implementation of a handler for the General Commissioning Matter cluster.
pub struct GenCommHandler<'a> {
    dataver: Dataver,
    matter: &'a Matter<'a>,
    commissioning_policy: &'a dyn CommPolicy,
}

impl<'a> GenCommHandler<'a> {
    /// Create a new instance of `GenCommHandler` with the given `Dataver` and `CommissioningPolicy`,
    /// commissioning `matter`.
    pub const fn new(
        dataver: Dataver,
        matter: &'a Matter<'a>,
        commissioning_policy: &'a dyn CommPolicy,
    ) -> Self {
        Self {
            dataver,
            matter,
            commissioning_policy,
        }
    }

    /// Adapt the handler instance to the generic `rs-matter` `Handler` trait
    pub const fn adapt(self) -> HandlerAdaptor<Self> {
        HandlerAdaptor(self)
    }

    /// Make the fail-safe end its contexts after the `MaxCumulativeFailsafeSeconds`
    /// this handler reports.
    fn apply_max_cumulative_failsafe(&self) {
        let secs = self.commissioning_policy.failsafe_max_cml_secs();

        self.matter
            .with_state(|state| state.failsafe.set_max_cumulative_secs(secs));
    }

    /// Return whether the supplied `NewRegulatoryConfig` value is allowed
    /// given the device's `LocationCapability`. Mirrors the matrix in Matter
    /// Core spec.
    fn is_regulatory_config_supported(
        policy: &dyn CommPolicy,
        new_config: RegulatoryLocationTypeEnum,
    ) -> bool {
        match policy.location_cap() {
            RegulatoryLocationTypeEnum::Indoor => {
                matches!(new_config, RegulatoryLocationTypeEnum::Indoor)
            }
            RegulatoryLocationTypeEnum::Outdoor => {
                matches!(new_config, RegulatoryLocationTypeEnum::Outdoor)
            }
            RegulatoryLocationTypeEnum::IndoorOutdoor => true,
        }
    }

    /// Check that the fail-safe is armed for the fabric of this session.
    ///
    /// A fail-safe armed by another fabric fails with `InvalidAuthentication`,
    /// the status that the General Commissioning cluster gives for it.
    // Not inlined, so that `with_armed_failsafe`, which is generic and is
    // copied for each command that calls it, does not copy this too.
    #[inline(never)]
    fn check_armed(failsafe: &FailSafe, session_mode: &SessionMode) -> Result<(), FailSafeError> {
        failsafe
            .check_armed(session_mode)
            .map_err(|err| match err.code() {
                FailSafeErrorCode::ArmedForOtherFabric => {
                    err.convert(FailSafeErrorCode::InvalidAuthentication).into()
                }
                _ => err,
            })
    }

    /// Execute the provided closure after checking that the failsafe is armed for the
    /// fabric of this session.
    ///
    /// If the check fails, an appropriate error is returned.
    pub(crate) fn with_armed_failsafe<'m, F, T, E>(
        matter: &'m Matter<'m>,
        ctx: impl OperationContext,
        f: F,
    ) -> Result<T, E>
    where
        F: FnOnce(&mut MatterState, &mut dyn FnMut()) -> Result<T, E>,
        E: From<DmError> + From<FailSafeError>,
    {
        let mut notify_mdns = || matter.transport().notify_comm_window_changed();

        ctx.transaction_id().with_state(matter, |state| {
            let sess = ctx.transaction_id().session(state.sessions);

            Self::check_armed(state.failsafe, sess.get_session_mode())?;

            f(state, &mut notify_mdns)
        })
    }
}

/// Opt-in General Commissioning metadata that additionally advertises the
/// **Network Recovery** feature (Matter 1.6, provisional): the `NR` FeatureMap
/// bit plus the `RecoveryIdentifier` and `NetworkRecoveryReason` attributes.
///
/// This mirrors [`GenCommHandler::CLUSTER`] but exposes those two provisional
/// attributes and sets the feature bit. The runtime [`GenCommHandler`] always
/// implements both reads, so - exactly like
/// [`basic_info::CLUSTER_DEVICE_LOCATION`](crate::dm::clusters::basic_info::CLUSTER_DEVICE_LOCATION) -
/// an application opts in purely by substituting this metadata for
/// [`GenCommHandler::CLUSTER`] in its endpoint's cluster list; nothing else in
/// the wiring changes.
pub const CLUSTER_NETWORK_RECOVERY: Cluster<'static> = FULL_CLUSTER
    .with_attrs(
        with!(required; AttributeId::RecoveryIdentifier | AttributeId::NetworkRecoveryReason),
    )
    .with_cmds(except!(CommandId::SetTCAcknowledgements))
    .with_features(Feature::NETWORK_RECOVERY.bits());

impl ClusterHandler for GenCommHandler<'_> {
    const CLUSTER: Cluster<'static> = FULL_CLUSTER
        .with_attrs(with!(required))
        .with_cmds(except!(CommandId::SetTCAcknowledgements));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn lifecycle(&self, ctx: impl HandlerContext, op: LifecycleOp) -> Result<(), DmError> {
        // Before any fail-safe is armed, including the one a PASE session arms
        if matches!(op, LifecycleOp::Startup) {
            self.apply_max_cumulative_failsafe();
        }

        if matches!(op, LifecycleOp::FabricRemoval { .. })
            && self.commissioning_policy.open_comm_window_on_last_fabric()
            && !self.matter.has_fabrics()
        {
            match self.matter.open_basic_comm_window(
                MAX_COMM_WINDOW_TIMEOUT_SECS,
                ctx.crypto(),
                &ctx,
            ) {
                // A window that is open already is left as it is
                Err(e) if e.code() == ErrorCode::Busy => (),
                result => result?,
            }
        }

        Ok(())
    }

    fn breadcrumb(&self, ctx: impl ReadContext) -> Result<u64, DmError> {
        ctx.transaction_id()
            .with_state(self.matter, |state| Ok(state.failsafe.breadcrumb()))
    }

    fn set_breadcrumb(&self, ctx: impl WriteContext, value: u64) -> Result<(), DmError> {
        ctx.transaction_id().with_state(self.matter, |state| {
            state.failsafe.set_breadcrumb(value);

            Ok(())
        })
    }

    fn basic_commissioning_info<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: BasicCommissioningInfoBuilder<P>,
    ) -> Result<P, DmError> {
        Ok(builder
            .fail_safe_expiry_length_seconds(self.commissioning_policy.failsafe_expiry_len_secs())?
            .max_cumulative_failsafe_seconds(self.commissioning_policy.failsafe_max_cml_secs())?
            .end()?)
    }

    fn regulatory_config(
        &self,
        ctx: impl ReadContext,
    ) -> Result<RegulatoryLocationTypeEnum, DmError> {
        // Until `SetRegulatoryConfig` stores an explicit value, report
        // `LocationCapability` - per the Matter Core spec that is the
        // default of `RegulatoryConfig`.
        ctx.transaction_id().with_state(self.matter, |state| {
            Ok(state
                .basic_info_settings
                .location_type
                .map(regulatory_location_to_cluster)
                .unwrap_or(self.commissioning_policy.location_cap()))
        })
    }

    fn location_capability(
        &self,
        _ctx: impl ReadContext,
    ) -> Result<RegulatoryLocationTypeEnum, DmError> {
        Ok(self.commissioning_policy.location_cap())
    }

    fn supports_concurrent_connection(&self, _ctx: impl ReadContext) -> Result<bool, DmError> {
        Ok(self.commissioning_policy.concurrent_connection_supported())
    }

    fn recovery_identifier<P: TLVBuilderParent>(
        &self,
        ctx: impl ReadContext,
        builder: OctetsBuilder<P>,
    ) -> Result<P, DmError> {
        // The 8-byte, big-endian encoding of the stable random identifier.
        // The same byte sequence is what a Recovery Node would carry in its
        // BLE Network-Recovery advertisement (see `RecoveryAdvData`).
        let id = random_setting(self.matter, &ctx, |settings| {
            &mut settings.recovery_identifier
        })?;

        Ok(builder.set(Octets::new(&id.to_be_bytes()))?)
    }

    fn network_recovery_reason(
        &self,
        _ctx: impl ReadContext,
    ) -> Result<Nullable<NetworkRecoveryReasonEnum>, DmError> {
        // Matter Core Spec 11.10.6.12: this attribute is null whenever the
        // node is not undergoing a Network Recovery flow. rs-matter core never
        // autonomously enters recovery mode (the flow is a platform-layer
        // concern), so the reason is always null.
        Ok(Nullable::none())
    }

    fn handle_arm_fail_safe<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: ArmFailSafeRequest<'_>,
        response: ArmFailSafeResponseBuilder<P>,
    ) -> Result<P, DmError> {
        let expiry_length_seconds = request.expiry_length_seconds()?;

        info!(
            "Got Arm Fail Safe Request, expiry {}s",
            expiry_length_seconds
        );

        // `ArmFailSafe(0)` means "force-expire the fail-safe context" per
        // Matter Core spec: if the fail-safe is armed,
        // the device SHALL roll back any uncommitted fabric / network state
        // and reset the breadcrumb. Route through `force_expiry` so that
        // in-flight `AddNOC` / `SetRegulatoryConfig` changes are reverted —
        // the bare `failsafe.arm(0, ...)` path only flips the state to
        // `Idle` and would leave the staged fabric committed.
        let mut expiry = None;

        let status = if expiry_length_seconds == 0 {
            let notify_mdns = || self.matter.transport().notify_comm_window_changed();
            let notify_change = |endpt_id, clust_id| ctx.notify_cluster_changed(endpt_id, clust_id);

            CmdError::status(
                ctx.transaction_id().with_state(self.matter, |state| {
                    let sess = ctx.transaction_id().session(state.sessions);
                    let pase_sess_id = matches!(sess.get_session_mode(), SessionMode::Pase { .. })
                        .then(|| sess.id());

                    expiry = state.failsafe.expire(
                        state.fabrics,
                        || {
                            state.sessions.remove_pase(pase_sess_id);
                        },
                        ctx.kv(),
                        notify_mdns,
                        notify_change,
                    )?;

                    Ok(())
                }),
                CommissioningErrorEnum::OK,
            )?
        } else {
            CmdError::status(
                ctx.transaction_id().with_state(self.matter, |state| {
                    let sess = ctx.transaction_id().session(state.sessions);

                    // Also here, for a node whose handlers never saw `Startup`
                    state
                        .failsafe
                        .set_max_cumulative_secs(self.commissioning_policy.failsafe_max_cml_secs());

                    Ok(state.failsafe.arm(
                        expiry_length_seconds,
                        request.breadcrumb()?,
                        sess.get_session_mode(),
                        state.pase.comm_window().is_some(),
                    )?)
                }),
                CommissioningErrorEnum::OK,
            )?
        };

        self.matter.transport().notify_timeouts_changed();

        // Outside `with_state`, since the broadcasts run the handlers inline
        if let Some(expiry) = expiry {
            self.matter.transport().notify_session_removed();

            expiry.notify(&ctx);
        }

        // Breadcrumb (and possibly failsafe-arm state) may have changed
        ctx.notify_own_cluster_changed();

        Ok(response.error_code(status)?.debug_text("")?.end()?)
    }

    fn handle_set_regulatory_config<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: SetRegulatoryConfigRequest<'_>,
        response: SetRegulatoryConfigResponseBuilder<P>,
    ) -> Result<P, DmError> {
        info!("Got Set Regulatory Config Request");

        let country_code = request.country_code()?;
        if country_code.len() != 2 {
            return Err(ImStatusErrorCode::ConstraintError.into());
        }

        // Per Matter Core spec, `NewRegulatoryConfig`
        // SHALL be one of the values supported by the device's
        // `LocationCapability`:
        //
        //   * `LocationCapability::Indoor`         -> only `Indoor`
        //   * `LocationCapability::Outdoor`        -> only `Outdoor`
        //   * `LocationCapability::IndoorOutdoor`  -> any of the three
        //
        // A request that violates this — including an enum value the device
        // doesn't even recognise — must be rejected with the cluster-level
        // `ValueOutsideRange` rather than a generic IM `Failure`. Decode the
        // enum defensively because TLV decoding will reject an unknown
        // variant before we ever see it (the test sends `3`).
        let location_type = request.new_regulatory_config();
        let breadcrumb = request.breadcrumb()?;

        let location_type = match location_type {
            Ok(loc) if Self::is_regulatory_config_supported(self.commissioning_policy, loc) => loc,
            _ => {
                return Ok(response
                    .error_code(CommissioningErrorEnum::ValueOutsideRange)?
                    .debug_text("")?
                    .end()?);
            }
        };

        let mut persist = Persist::new(ctx.kv());

        ctx.transaction_id().with_state(self.matter, |state| {
            state.basic_info_settings.set_location(country_code);
            state.basic_info_settings.location_type =
                Some(regulatory_location_from_cluster(location_type));

            state.failsafe.set_breadcrumb(breadcrumb);

            state.basic_info_settings.store_persist(&mut persist)?;

            Ok::<_, DmError>(())
        })?;

        persist.run()?;

        // Regulatory config mutates both this cluster (RegulatoryConfig, Breadcrumb)
        // and Basic Information (Location) on the same endpoint
        ctx.notify_own_endpoint_changed();

        Ok(response
            .error_code(CommissioningErrorEnum::OK)?
            .debug_text("")?
            .end()?)
    }

    fn handle_commissioning_complete<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        response: CommissioningCompleteResponseBuilder<P>,
    ) -> Result<P, DmError> {
        info!("Got Commissioning Complete Request");

        let notify_change = |endpt_id, clust_id| ctx.notify_cluster_changed(endpt_id, clust_id);

        // The commissioning fails rather than succeeding without the fabric
        let mut persist = FabricPersist::strict(ctx.kv());

        let status = CmdError::status(
            Self::with_armed_failsafe(self.matter, &ctx, |state, notify_mdns| {
                let sess = ctx.transaction_id().session(state.sessions);
                // Spec: on
                // `CommissioningComplete` the PASE session SHALL be
                // terminated. The current command is being delivered over
                // that PASE, so mark it `expired` (response can still go
                // out, no further exchanges accepted) and let the LRU
                // eviction reclaim the slot. Without this the promoted
                // PASE leaks across commissioning rounds and eventually
                // exhausts the session table — visible as `BUSY` on the
                // next round's `PBKDFParamRequest` (TC_CADMIN_1_19 hit
                // this on the 4th round of `SupportedFabrics` rounds).
                // Modern controllers (CHIP SDK 1.4+) run a
                // `FindOperationalForCommissioningComplete` step before
                // sending `CommissioningComplete`, so this command
                // typically arrives over the new operational CASE session
                // rather than over PASE. In that case the current session
                // doesn't need preserving and we just drop every PASE
                // session unconditionally. (For legacy behaviour where the
                // command does come over PASE we still preserve the
                // current one.)
                let pase_sess_id =
                    matches!(sess.get_session_mode(), SessionMode::Pase { .. }).then(|| sess.id());

                let next_fab_idx = state.fabrics.next_fab_idx();

                // Persist the fabric prior to sending the other party a "success" status,
                // and to disarming: a fabric that cannot be persisted stays under the
                // fail-safe, whose expiry reverts it.
                // The next fabric index goes first, as the expiry keeps a fabric found in storage
                state.failsafe.disarm_with(
                    sess.get_session_mode(),
                    state.fabrics,
                    |fabric| -> Result<(), CmdError<_>> {
                        persist.store_next_fab_idx(next_fab_idx)?;
                        Ok(persist.store(fabric)?)
                    },
                )?;

                state.pase.close_comm_window(notify_mdns, notify_change)?;
                state.sessions.remove_pase(pase_sess_id);
                self.matter.transport().notify_session_removed();

                Ok(())
            }),
            CommissioningErrorEnum::OK,
        )?;

        persist.run()?;

        if matches!(status, CommissioningErrorEnum::OK) {
            // Let the handlers persist what they staged under the fail-safe
            // (the network settings and the like), also prior to the response.
            // Outside `with_state`, since the broadcast runs the handlers inline.
            ctx.broadcast_lifecycle(LifecycleOp::FailSafeCommit)?;

            info!("Commissioning complete, fabric and network settings persisted");
        }

        // Commissioning-complete mutates many clusters on the root endpoint:
        // breadcrumb (this cluster), fabrics (NOC), networks (NetCommissioning).
        // The closed commissioning window was already notified via `notify_change`.
        ctx.notify_own_endpoint_changed();

        Ok(response.error_code(status)?.debug_text("")?.end()?)
    }

    fn handle_set_tc_acknowledgements<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _request: SetTCAcknowledgementsRequest<'_>,
        _response: SetTCAcknowledgementsResponseBuilder<P>,
    ) -> Result<P, DmError> {
        Err(ImStatusErrorCode::UnsupportedCommand.into())
    }
}

impl Debug for GenCommHandler<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GenCommHandler")
            .field("dataver", &self.dataver)
            .finish()
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for GenCommHandler<'_> {
    fn format(&self, fmt: defmt::Formatter) {
        defmt::write!(fmt, "GenCommHandler {{ dataver: {} }}", self.dataver);
    }
}

/// Convert a regulatory location type of the cluster to the node's one
fn regulatory_location_from_cluster(
    location: RegulatoryLocationTypeEnum,
) -> RegulatoryLocationType {
    match location {
        RegulatoryLocationTypeEnum::Indoor => RegulatoryLocationType::Indoor,
        RegulatoryLocationTypeEnum::Outdoor => RegulatoryLocationType::Outdoor,
        RegulatoryLocationTypeEnum::IndoorOutdoor => RegulatoryLocationType::IndoorOutdoor,
    }
}

/// Convert a regulatory location type of the node to the cluster's one
fn regulatory_location_to_cluster(location: RegulatoryLocationType) -> RegulatoryLocationTypeEnum {
    match location {
        RegulatoryLocationType::Indoor => RegulatoryLocationTypeEnum::Indoor,
        RegulatoryLocationType::Outdoor => RegulatoryLocationTypeEnum::Outdoor,
        RegulatoryLocationType::IndoorOutdoor => RegulatoryLocationTypeEnum::IndoorOutdoor,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::dm::DmErrorCode;
    use crate::fabric::FabricErrorCode;

    use super::*;

    #[test]
    fn failsafe_errors_are_answered_as_the_cluster_defines() {
        let status = |code: FailSafeErrorCode| {
            CmdError::status(
                Err(FailSafeError::new(code).into()),
                CommissioningErrorEnum::OK,
            )
            .map_err(|err| err.code())
        };

        for (code, expected) in [
            (
                FailSafeErrorCode::Busy,
                CommissioningErrorEnum::BusyWithOtherAdmin,
            ),
            (
                FailSafeErrorCode::ArmedForOtherFabric,
                CommissioningErrorEnum::BusyWithOtherAdmin,
            ),
            (
                FailSafeErrorCode::InvalidAuthentication,
                CommissioningErrorEnum::InvalidAuthentication,
            ),
            (
                FailSafeErrorCode::FailSafeRequired,
                CommissioningErrorEnum::NoFailSafe,
            ),
        ] {
            assert_eq!(status(code), Ok(expected), "{code:?}");
        }

        // Not a status of the cluster
        assert_eq!(
            status(FailSafeErrorCode::Fabric(FabricErrorCode::NotFound)),
            Err(DmErrorCode::Status(ImStatusErrorCode::NotFound))
        );

        assert_eq!(
            CmdError::status(Ok(()), CommissioningErrorEnum::OK).map_err(|err| err.code()),
            Ok(CommissioningErrorEnum::OK)
        );
    }
}
