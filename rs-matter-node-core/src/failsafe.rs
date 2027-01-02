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

use core::num::NonZeroU8;

use crate::cert::{CertError, CertRef, MAX_CERT_TLV_LEN};
use crate::crypto::{
    CanonAeadKeyRef, CanonPkcSecretKey, CanonPkcSecretKeyRef, Crypto, CryptoError, PublicKey,
    SecretKey, SigningSecretKey, PKC_SECRET_KEY_ZEROED,
};
use crate::dm::ROOT_ENDPOINT_ID;
use crate::dm::{ClusterId, DmError, DmErrorCode, EndptId, HandlerContext, LifecycleOp};
use crate::error::ErrorCode;
use crate::fabric::{Fabric, FabricError, FabricErrorCode, Fabrics};
use crate::im::ImStatusErrorCode;
use crate::persist::KvBlobStoreAccess;
use crate::session::SessionMode;
use crate::tlv::TLVElement;
use crate::utils::bitflags::bitflags;
use crate::utils::epoch::UtcTime;
use crate::utils::init::{init, Init};
use crate::utils::storage::Vec;
use crate::utils::timers::{Duration, Instant};

rs_matter_utils::error_type!(
    /// The error of the commissioning fail-safe.
    pub FailSafeError, FailSafeErrorCode
);

/// The errors of the commissioning fail-safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FailSafeErrorCode {
    /// The fail-safe is not armed.
    FailSafeRequired,
    /// The fail-safe cannot be armed now: over CASE while a commissioning
    /// window is open, or for a resumed commissioning while it is armed.
    Busy,
    /// The session is plain text, or the command needs a CASE session.
    InvalidAuthentication,
    /// The fail-safe was armed by another fabric.
    ArmedForOtherFabric,
    /// The command is out of order in the fail-safe, e.g. a second `AddNOC`.
    OutOfSequence,
    /// No `CSRRequest` was received in the fail-safe.
    MissingCsr,
    /// The root certificate does not verify, allows more than one
    /// intermediate CA, or is too large.
    InvalidRootCert,
    /// The NOC chain does not verify.
    InvalidNoc,
    /// The public key of the NOC is not the one of the `CSRRequest`.
    InvalidPublicKey,
    /// A fabric with the same ID and root exists, or `UpdateNOC` changes the
    /// fabric ID.
    FabricConflict,
    /// The `CaseAdminSubject` is neither a node ID nor a CAT.
    InvalidAdminSubject,
    /// A certificate that verified cannot be read, e.g. its fabric ID.
    InvalidCert,
    /// A cryptographic operation failed, e.g. generating the key of a
    /// `CSRRequest`.
    Crypto,
    /// An error of the fabric table.
    Fabric(FabricErrorCode),
}

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `FailSafeError`.
//
// Each code maps to the legacy code that was raised for the same failure, so
// that the status a peer gets, and the codes that `rs-matter-dm` matches on,
// stay as they were.
impl From<FailSafeErrorCode> for ErrorCode {
    fn from(value: FailSafeErrorCode) -> Self {
        match value {
            FailSafeErrorCode::FailSafeRequired => ErrorCode::FailSafeRequired,
            FailSafeErrorCode::Busy => ErrorCode::Busy,
            FailSafeErrorCode::InvalidAuthentication => ErrorCode::GennCommInvalidAuthentication,
            FailSafeErrorCode::ArmedForOtherFabric => ErrorCode::NocInvalidFabricIndex,
            FailSafeErrorCode::OutOfSequence => ErrorCode::ConstraintError,
            FailSafeErrorCode::MissingCsr => ErrorCode::NocMissingCsr,
            FailSafeErrorCode::InvalidRootCert => ErrorCode::InvalidCommand,
            FailSafeErrorCode::InvalidNoc => ErrorCode::NocInvalidNoc,
            FailSafeErrorCode::InvalidPublicKey => ErrorCode::NocInvalidPublicKey,
            FailSafeErrorCode::FabricConflict => ErrorCode::NocFabricConflict,
            FailSafeErrorCode::InvalidAdminSubject => ErrorCode::NocInvalidAdminSubject,
            FailSafeErrorCode::InvalidCert | FailSafeErrorCode::Crypto => ErrorCode::InvalidData,
            FailSafeErrorCode::Fabric(code) => code.into(),
        }
    }
}

impl From<FabricErrorCode> for FailSafeErrorCode {
    fn from(value: FabricErrorCode) -> Self {
        Self::Fabric(value)
    }
}

// A fabric error keeps its code, e.g. so that a fabric that is not found is
// still answered with `NOT_FOUND`.
rs_matter_utils::error_from!(FabricError => FailSafeError);

// No caller acts on the code of a certificate or crypto error that the
// fail-safe meets, so each becomes one code. With `alloc` and `backtrace`, the
// error is kept as the source.
rs_matter_utils::error_from!(CertError => FailSafeError, |err| {
    err.convert(FailSafeErrorCode::InvalidCert).into()
});
rs_matter_utils::error_from!(CryptoError => FailSafeError, |err| {
    err.convert(FailSafeErrorCode::Crypto).into()
});

/// For the cluster handlers of `rs-matter-dm`: each code becomes the status
/// that the peer gets for it.
///
/// The commissioning commands answer some codes with a status code of their
/// cluster, e.g. `InvalidNoc`. Those codes become `FAILURE` here: the handlers
/// pick the cluster's status code before they convert.
impl From<FailSafeErrorCode> for DmErrorCode {
    fn from(value: FailSafeErrorCode) -> Self {
        let status = match value {
            FailSafeErrorCode::FailSafeRequired => ImStatusErrorCode::FailSafeRequired,
            FailSafeErrorCode::Busy => ImStatusErrorCode::Busy,
            FailSafeErrorCode::OutOfSequence => ImStatusErrorCode::ConstraintError,
            FailSafeErrorCode::InvalidRootCert => ImStatusErrorCode::InvalidCommand,
            FailSafeErrorCode::Fabric(code) => return code.into(),
            FailSafeErrorCode::InvalidAuthentication
            | FailSafeErrorCode::ArmedForOtherFabric
            | FailSafeErrorCode::MissingCsr
            | FailSafeErrorCode::InvalidNoc
            | FailSafeErrorCode::InvalidPublicKey
            | FailSafeErrorCode::FabricConflict
            | FailSafeErrorCode::InvalidAdminSubject
            | FailSafeErrorCode::InvalidCert
            | FailSafeErrorCode::Crypto => ImStatusErrorCode::Failure,
        };

        DmErrorCode::Status(status)
    }
}

// With `alloc` and `backtrace`, the `FailSafeError` is kept as the source.
rs_matter_utils::error_from!(FailSafeError => DmError);

bitflags! {
    #[repr(transparent)]
    #[derive(Default)]
    #[cfg_attr(not(feature = "defmt"), derive(Debug, Copy, Clone, Eq, PartialEq, Hash))]
    pub struct NocFlags: u8 {
        const ADD_CSR_REQ_RECVD = 0x01;
        const UPDATE_CSR_REQ_RECVD = 0x02;
        const ADD_ROOT_CERT_RECVD = 0x04;
        const ADD_NOC_RECVD = 0x08;
        const UPDATE_NOC_RECVD = 0x10;
    }
}

#[derive(PartialEq)]
pub struct ArmedCtx {
    armed_at: Instant,
    timeout_secs: u16,
    /// When the context ends regardless of re-arms: set when it is created,
    /// `MaxCumulativeFailsafeSeconds` later, and never moved
    cumulative_expires_at: Instant,
    fab_idx: u8,
    flags: NocFlags,
}

impl ArmedCtx {
    fn new(timeout_secs: u16, max_cumulative_secs: u16, fab_idx: u8, flags: NocFlags) -> Self {
        let now = Instant::now();

        Self {
            armed_at: now,
            timeout_secs,
            cumulative_expires_at: now
                .saturating_add(Duration::from_secs(max_cumulative_secs as u64)),
            fab_idx,
            flags,
        }
    }

    /// When the context expires: at the end of the armed timeout, or of its
    /// cumulative lifetime, whichever comes first.
    fn expires_at(&self) -> Instant {
        self.armed_at
            .saturating_add(Duration::from_secs(self.timeout_secs as u64))
            .min(self.cumulative_expires_at)
    }
}

#[derive(PartialEq)]
pub enum State {
    Idle,
    Armed(ArmedCtx),
}

/// Default fail-safe expiry length used when the device implicitly arms the
/// fail-safe (e.g. on PASE session establishment). Mirrors
/// `CHIP_DEVICE_CONFIG_FAILSAFE_EXPIRY_LENGTH_SEC` from the reference SDK.
pub const DEFAULT_FAILSAFE_EXPIRY_SECS: u16 = 60;

/// Default `MaxCumulativeFailsafeSeconds`, the longest a fail-safe context
/// lasts however often it is re-armed, until [`FailSafe::set_max_cumulative_secs`]
/// sets the node's own.
pub const DEFAULT_FAILSAFE_MAX_CUMULATIVE_SECS: u16 = 900;

/// The ID of the Operational Credentials cluster.
const OPERATIONAL_CREDENTIALS_CLUSTER_ID: ClusterId = 0x003E;

/// The outcome of a fail-safe expiry.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Expiry {
    /// The fabric the rollback removed, if any.
    pub removed_fabric: Option<NonZeroU8>,
}

impl Expiry {
    /// Broadcast the expiry to the handlers of `ctx`: `LifecycleOp::FailSafeExpiry`,
    /// then the removal of the fabric the rollback dropped, if any.
    ///
    /// The broadcasts run the handlers inline, so this must NOT be called
    /// while holding the Matter state lock.
    ///
    /// The expiry removes the PASE sessions, so the caller also has to tell the
    /// waiters on them, with `Transport::notify_session_removed`.
    pub fn notify(&self, ctx: impl HandlerContext) {
        if let Err(e) = ctx.broadcast_lifecycle(LifecycleOp::FailSafeExpiry) {
            warn!("Failed to broadcast the fail-safe expiry: {:?}", e);
        }

        if let Some(fab_idx) = self.removed_fabric {
            ctx.notify_fabric_removed(fab_idx);
        }
    }
}

pub struct FailSafe {
    state: State,
    secret_key: CanonPkcSecretKey,
    root_ca: Vec<u8, { MAX_CERT_TLV_LEN }>,
    breadcrumb: u64,
    max_cumulative_secs: u16,
}

impl FailSafe {
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            state: State::Idle,
            secret_key: PKC_SECRET_KEY_ZEROED,
            root_ca: Vec::new(),
            breadcrumb: 0,
            max_cumulative_secs: DEFAULT_FAILSAFE_MAX_CUMULATIVE_SECS,
        }
    }

    pub fn init() -> impl Init<Self> {
        init!(Self {
            state: State::Idle,
            secret_key <- CanonPkcSecretKey::init(),
            root_ca <- Vec::init(),
            breadcrumb: 0,
            max_cumulative_secs: DEFAULT_FAILSAFE_MAX_CUMULATIVE_SECS
        })
    }

    /// Set `MaxCumulativeFailsafeSeconds`, the longest a fail-safe context
    /// lasts however often it is re-armed. Applies to the contexts created
    /// from now on: an armed one keeps its lifetime.
    pub fn set_max_cumulative_secs(&mut self, secs: u16) {
        self.max_cumulative_secs = secs;
    }

    /// Check if the fail-safe timer has expired and if so disarms and restores the state of the fabric as well as
    /// the basic info settings.
    ///
    /// This should be called periodically to ensure that the fail-safe state is updated in a timely manner.
    /// Ideally, it should also be called at the beginning of any API that requires the fail-safe to be armed to ensure that the state is up to date.
    ///
    /// Returns the outcome of the expiry, if the fail-safe did expire (see
    /// [`FailSafe::expire`]).
    pub fn check_failsafe_timeout<S>(
        &mut self,
        fabrics: &mut Fabrics,
        remove_pase_sessions: impl FnOnce(),
        kv: S,
        mdns_notif: impl FnMut(),
        notify_change: impl FnMut(EndptId, ClusterId),
    ) -> Option<Expiry>
    where
        S: KvBlobStoreAccess,
    {
        if let State::Armed(ctx) = &self.state {
            if Instant::now() >= ctx.expires_at() {
                // Timeout path: no caller exchange to preserve, so wipe
                // every PASE session along with the fabric rollback.
                return self.expire(fabrics, remove_pase_sessions, kv, mdns_notif, notify_change);
            }
        }

        None
    }

    /// Force the fail-safe context to expire immediately, rolling back any
    /// fabric changes that the in-flight commissioning had staged and
    /// resetting the breadcrumb to 0.
    ///
    /// `remove_pase_sessions` removes the PASE sessions, which are orphaned by
    /// the rollback. When the trigger arrived over PASE, it should keep the
    /// session of the triggering exchange alive (marked expired), so that the
    /// response can still be sent before the slot is reclaimed.
    ///
    /// Returns `None` if the fail-safe was not armed. Otherwise, the caller
    /// must broadcast `LifecycleOp::FailSafeExpiry` once the Matter state lock
    /// is released, so that the handlers drop what they staged (networks and
    /// the like), and `HandlerContext::notify_fabric_removed` for the
    /// returned removed fabric. That is a fabric added by the in-flight
    /// `AddNOC`, which has no persisted copy yet; a pre-existing fabric
    /// mutated by `UpdateNOC` is resurrected from its persisted copy instead.
    pub fn expire<S>(
        &mut self,
        fabrics: &mut Fabrics,
        remove_pase_sessions: impl FnOnce(),
        kv: S,
        mut mdns_notif: impl FnMut(),
        mut notify_change: impl FnMut(EndptId, ClusterId),
    ) -> Option<Expiry>
    where
        S: KvBlobStoreAccess,
    {
        let State::Armed(ctx) = &self.state else {
            return None;
        };

        warn!(
            "Fail-Safe timeout expired for fabric {}, disarming",
            ctx.fab_idx
        );

        let fab_idx_raw = ctx.fab_idx;
        let mut removed_fabric = None;

        if let Some(fab_idx) = NonZeroU8::new(fab_idx_raw) {
            // A fabric that was removed while the fail-safe was armed has nothing to
            // roll back, and must not come back from storage
            if fabrics.remove(fab_idx).is_ok() {
                kv.access(|mut kv, buf| fabrics.add_load(fab_idx.get(), &mut kv, buf));

                removed_fabric = fabrics.get(fab_idx).is_none().then_some(fab_idx);
            }
        }

        // Any PASE session that was in flight under this fail-safe is
        // now orphaned: its commissioning attempt was rolled back, so the
        // session has nothing to do and should not stick around to fill
        // the session table (same leak class fixed for
        // `CommissioningComplete`).
        remove_pase_sessions();

        self.state = State::Idle;
        self.breadcrumb = 0;

        mdns_notif();

        // The rollback above restores attributes visible to subscribers —
        // `OperationalCredentials::NOCs` / `Fabrics` (including `vvsc`,
        // `VIDVerificationStatement`, `vendorID` mutated in-failsafe by
        // `SetVIDVerificationStatement`) — to their persisted values. Notify
        // so any active subscriptions re-report.
        //
        // TODO: this only flags subscriptions for re-reporting; it does
        // *not* bump the affected clusters' data versions. `Failsafe`
        // has no handle to the cluster meta needed to do that. Pre-existing
        // limitation, not introduced by the timeout-vs-force-expiry path.
        notify_change(ROOT_ENDPOINT_ID, OPERATIONAL_CREDENTIALS_CLUSTER_ID);

        Some(Expiry { removed_fabric })
    }

    pub fn arm(
        &mut self,
        timeout_secs: u16,
        breadcrumb: u64,
        session_mode: &SessionMode,
        comm_window_open: bool,
    ) -> Result<(), FailSafeError> {
        if matches!(self.state, State::Idle) {
            if matches!(session_mode, SessionMode::PlainText) {
                // Only PASE and CASE sessions supported
                return Err(FailSafeErrorCode::InvalidAuthentication.into());
            }

            if comm_window_open && matches!(session_mode, SessionMode::Case { .. }) {
                // Cannot arm via CASE while there's an active window
                return Err(FailSafeErrorCode::Busy.into());
            }

            // if !comm_window_open && !matches!(session_mode, SessionMode::Case { .. }) {
            //     // Cannot arm via PASE if there is no active commissioning window
            //     return Err(FailSafeErrorCode::InvalidAuthentication.into());
            // }

            if timeout_secs == 0 {
                // Expiring a fail-safe which is not armed succeeds without side effects
                return Ok(());
            }

            self.state = State::Armed(ArmedCtx::new(
                timeout_secs,
                self.max_cumulative_secs,
                session_mode.fab_idx(),
                NocFlags::empty(),
            ));
            self.breadcrumb = breadcrumb;

            return Ok(());
        }

        // Re-arm

        self.check_state(
            session_mode,
            NocFlags::empty(),
            NocFlags::empty(),
            NocFlags::empty(),
        )?;

        let State::Armed(ctx) = &mut self.state else {
            // Impossible, as we checked for Idle above
            unreachable!();
        };

        if timeout_secs > 0 {
            ctx.armed_at = Instant::now();
            ctx.timeout_secs = timeout_secs;
            self.breadcrumb = breadcrumb;
        } else {
            // As per the spec, when timeout seconds is 0, we have to actually disarm
            self.state = State::Idle;
            self.breadcrumb = 0;
        }

        Ok(())
    }

    pub fn disarm<'a>(
        &mut self,
        session_mode: &SessionMode,
        fabrics: &'a mut Fabrics,
    ) -> Result<&'a mut Fabric, FailSafeError> {
        self.disarm_with(session_mode, fabrics, |_| Ok(()))
    }

    /// Like [`Self::disarm`], running `commit` on the fabric first. If `commit`
    /// fails, the fail-safe stays armed, for its expiry to revert the fabric.
    pub fn disarm_with<'a, F, E>(
        &mut self,
        session_mode: &SessionMode,
        fabrics: &'a mut Fabrics,
        commit: F,
    ) -> Result<&'a mut Fabric, E>
    where
        F: FnOnce(&Fabric) -> Result<(), E>,
        E: From<FailSafeError>,
    {
        if matches!(self.state, State::Idle) {
            error!("Received Fail-Safe Disarm without it being armed");
            return Err(FailSafeError::from(FailSafeErrorCode::FailSafeRequired).into());
        }

        // Has to be a CASE session
        let fab_idx = Self::get_case_fab_idx(session_mode)?;

        self.check_state(
            session_mode,
            NocFlags::empty(),
            NocFlags::empty(),
            NocFlags::empty(),
        )?;

        let fabric = fabrics
            .fabric_mut(fab_idx)
            .map_err(|err| -> FailSafeError { err.into() })?;

        commit(fabric)?;

        self.state = State::Idle;
        self.breadcrumb = 0;

        Ok(fabric)
    }

    /// When the armed fail-safe expires, or `None` if it is not armed.
    pub fn expires_at(&self) -> Option<Instant> {
        match &self.state {
            State::Armed(ctx) => Some(ctx.expires_at()),
            _ => None,
        }
    }

    pub fn is_armed(&self) -> bool {
        matches!(self.state, State::Armed(_))
    }

    /// Return the trusted root certificate that has been staged via
    /// `AddTrustedRootCertificate` while the fail-safe is armed but has not
    /// yet been bound to a fabric via `AddNOC` / `UpdateNOC`.
    ///
    /// Once `AddNOC` or `UpdateNOC` is processed the root certificate is
    /// owned by the (new or updated) fabric and is reported through the
    /// fabric table; until then it has no fabric association but the spec
    /// still requires it to appear in the `TrustedRootCertificates` list
    /// (Matter Core spec, NodeOperationalCredentials cluster).
    pub fn pending_root_ca(&self) -> Option<&[u8]> {
        let State::Armed(ctx) = &self.state else {
            return None;
        };

        if !ctx.flags.contains(NocFlags::ADD_ROOT_CERT_RECVD) {
            return None;
        }

        if ctx
            .flags
            .intersects(NocFlags::ADD_NOC_RECVD | NocFlags::UPDATE_NOC_RECVD)
        {
            return None;
        }

        (!self.root_ca.is_empty()).then_some(self.root_ca.as_slice())
    }

    /// Drop the trusted root certificate staged via `AddTrustedRootCertificate`,
    /// if no `AddNOC` / `UpdateNOC` has bound it to a fabric yet.
    ///
    /// For fabric removal: the root is then not referenced by any operational
    /// certificate, so it must go. The fail-safe stays armed, and another
    /// `AddTrustedRootCertificate` in it is still refused.
    pub fn drop_pending_root_ca(&mut self) {
        if self.pending_root_ca().is_some() {
            self.root_ca.clear();
        }
    }

    pub fn is_armed_for(&self, caller_fab_idx: u8) -> bool {
        match self.state {
            State::Idle => false,
            State::Armed(ArmedCtx { fab_idx, .. }) => fab_idx == caller_fab_idx,
        }
    }

    /// Whether the current fail-safe context already has an in-flight
    /// `AddNOC` or `UpdateNOC` for `caller_fab_idx`. Used by
    /// `SetVIDVerificationStatement` to decide whether the VID-verification
    /// mutation rides along with the pending fabric (and thus rolls back
    /// on fail-safe expiry) or is committed to storage immediately.
    pub fn has_pending_noc_for(&self, caller_fab_idx: NonZeroU8) -> bool {
        let State::Armed(ctx) = &self.state else {
            return false;
        };
        ctx.fab_idx == caller_fab_idx.get()
            && ctx
                .flags
                .intersects(NocFlags::ADD_NOC_RECVD | NocFlags::UPDATE_NOC_RECVD)
    }

    pub fn check_armed(&self, session_mode: &SessionMode) -> Result<(), FailSafeError> {
        self.check_state(
            session_mode,
            NocFlags::empty(),
            NocFlags::empty(),
            NocFlags::empty(),
        )
    }

    pub fn add_trusted_root_cert<C: Crypto>(
        &mut self,
        crypto: C,
        time: UtcTime,
        session_mode: &SessionMode,
        root_ca: &[u8],
        buf: &mut [u8],
    ) -> Result<(), FailSafeError> {
        self.check_state(
            session_mode,
            NocFlags::empty(),
            NocFlags::ADD_ROOT_CERT_RECVD,
            NocFlags::ADD_ROOT_CERT_RECVD,
        )?;

        // Validate the candidate RCAC by checking its self-signature (a Matter
        // RCAC is self-issued, so the certificate's own public key must verify
        // the certificate's signature). Any decode or signature failure must
        // surface as `INVALID_COMMAND` per Matter Core spec
        // (`AddTrustedRootCertificate`), not as the generic `Failure` we'd
        // otherwise get from the `CertError`.
        {
            let root_ref = CertRef::new(TLVElement::new(root_ca));
            root_ref
                .verify_chain_start(&crypto, time)
                .finalise(buf)
                .map_err(|_| FailSafeErrorCode::InvalidRootCert)?;

            // Matter spec extra: an RCAC SHALL NOT carry a
            // `pathLenConstraint` greater than `1` — the deepest valid
            // Matter chain is RCAC → ICAC → NOC, i.e. at most one
            // intermediate CA below the root. Mirrors CHIP's
            // `ValidateChipRCAC`.
            if let Some(path_len) = root_ref
                .basic_constraints_path_len()
                .map_err(|_| FailSafeErrorCode::InvalidRootCert)?
            {
                if path_len > 1 {
                    Err(FailSafeErrorCode::InvalidRootCert)?;
                }
            }
        }

        self.root_ca.clear();
        self.root_ca
            .extend_from_slice(root_ca)
            .map_err(|_| FailSafeErrorCode::InvalidRootCert)?;

        self.add_flags(NocFlags::ADD_ROOT_CERT_RECVD);

        Ok(())
    }

    pub fn add_csr_req<C: Crypto>(
        &mut self,
        crypto: C,
        session_mode: &SessionMode,
    ) -> Result<CanonPkcSecretKeyRef<'_>, FailSafeError> {
        self.check_state(
            session_mode,
            NocFlags::empty(),
            NocFlags::ADD_CSR_REQ_RECVD | NocFlags::UPDATE_CSR_REQ_RECVD,
            NocFlags::ADD_CSR_REQ_RECVD,
        )?;

        let crypto_secret_key = crypto.generate_secret_key()?;
        crypto_secret_key.write_canon(&mut self.secret_key)?;

        self.add_flags(NocFlags::ADD_CSR_REQ_RECVD);

        Ok(self.secret_key.reference())
    }

    pub fn update_csr_req<C: Crypto>(
        &mut self,
        crypto: C,
        session_mode: &SessionMode,
    ) -> Result<CanonPkcSecretKeyRef<'_>, FailSafeError> {
        // Must be a CASE session
        Self::get_case_fab_idx(session_mode)?;

        self.check_state(
            session_mode,
            NocFlags::empty(),
            NocFlags::ADD_CSR_REQ_RECVD | NocFlags::UPDATE_CSR_REQ_RECVD,
            NocFlags::UPDATE_CSR_REQ_RECVD,
        )?;

        crypto
            .generate_secret_key()?
            .write_canon(&mut self.secret_key)?;

        self.add_flags(NocFlags::UPDATE_CSR_REQ_RECVD);

        Ok(self.secret_key.reference())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_noc<'a, C: Crypto>(
        &mut self,
        crypto: C,
        time: UtcTime,
        fabrics: &'a mut Fabrics,
        session_mode: &SessionMode,
        icac: Option<&[u8]>,
        noc: &[u8],
        buf: &mut [u8],
        mut mdns_notif: impl FnMut(),
    ) -> Result<&'a mut Fabric, FailSafeError> {
        let fab_idx = Self::get_case_fab_idx(session_mode)?;

        // `UpdateNOC` only requires the corresponding `CSRRequest` (with
        // `isForUpdateNOC=true`) to have been processed in this fail-safe
        // context. Per Matter Core spec it must NOT
        // have been preceded by `AddTrustedRootCertificate`, `AddNOC`,
        // `UpdateNOC`, or a CSRRequest of the wrong kind — those go in
        // `absent`. `validate_certs` further down uses the *committed*
        // root cert (`fabrics.fabric(fab_idx).root_ca()`), not anything
        // staged via AddTrustedRootCertificate.
        self.check_state(
            session_mode,
            NocFlags::UPDATE_CSR_REQ_RECVD,
            NocFlags::ADD_ROOT_CERT_RECVD
                | NocFlags::ADD_NOC_RECVD
                | NocFlags::ADD_CSR_REQ_RECVD
                | NocFlags::UPDATE_NOC_RECVD,
            NocFlags::UPDATE_NOC_RECVD,
        )?;

        {
            let noc_ref = CertRef::new(TLVElement::new(noc));
            let icac_ref = icac.map(|icac| CertRef::new(TLVElement::new(icac)));
            // `UpdateNOC` re-uses the existing fabric's root cert; it does
            // not consume one staged via `AddTrustedRootCertificate` (the
            // `absent` constraint above ensures none was staged).
            let fabric_root_ca = fabrics.fabric(fab_idx)?.root_ca();
            let root_ref = CertRef::new(TLVElement::new(fabric_root_ca));

            // Validate the certs first. A chain that doesn't pass
            // signature verification (or that doesn't chain back to the
            // staged root) is reported as `kInvalidNOC` cluster status per
            // Matter Core spec (`UpdateNOC`).
            Self::validate_certs(&crypto, time, &noc_ref, icac_ref.as_ref(), &root_ref, buf)
                .map_err(|_| FailSafeErrorCode::InvalidNoc)?;

            // The NOC's public key must match the public key derived from
            // the most recent `CSRRequest(isForUpdateNOC=true)` (Matter
            // Core spec).
            let mut csr_pubkey = crate::crypto::CanonPkcPublicKey::new();
            crypto
                .secret_key(self.secret_key.reference())?
                .pub_key()?
                .write_canon(&mut csr_pubkey)?;
            if csr_pubkey.access().as_slice() != noc_ref.pubkey()? {
                Err(FailSafeErrorCode::InvalidPublicKey)?;
            }

            // Check that the fabric ID in the NOC matches the fabric
            // being updated. The root cert pubkey check is implicit: the
            // chain validation above used the fabric's own root cert.

            let fabric_id = noc_ref.get_fabric_id()?;
            let fabric = fabrics.fabric(fab_idx)?;

            if fabric_id != fabric.fabric_id() {
                Err(FailSafeErrorCode::FabricConflict)?;
            }
        }

        // `Fabrics::update` keeps the existing root cert in place — no
        // need (and no reason) to copy it out of the fabric just to pass
        // it back in.
        let fabric = fabrics.update(
            &crypto,
            fab_idx,
            self.secret_key.reference(),
            noc,
            icac.unwrap_or(&[]),
        )?;

        let State::Armed(ctx) = &mut self.state else {
            // Impossible to be in any other state because otherwise
            // check_state would have failed
            unreachable!();
        };

        ctx.fab_idx = fabric.fab_idx().get();
        self.add_flags(NocFlags::UPDATE_NOC_RECVD);

        mdns_notif();

        Ok(fabric)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_noc<'a, C: Crypto>(
        &mut self,
        crypto: C,
        time: UtcTime,
        fabrics: &'a mut Fabrics,
        session_mode: &SessionMode,
        vendor_id: u16,
        icac: Option<&[u8]>,
        noc: &[u8],
        ipk: &[u8],
        case_admin_subject: u64,
        buf: &mut [u8],
        mut mdns_notif: impl FnMut(),
    ) -> Result<&'a mut Fabric, FailSafeError> {
        self.check_state(
            session_mode,
            NocFlags::ADD_ROOT_CERT_RECVD | NocFlags::ADD_CSR_REQ_RECVD,
            NocFlags::ADD_NOC_RECVD | NocFlags::UPDATE_CSR_REQ_RECVD | NocFlags::UPDATE_NOC_RECVD,
            NocFlags::ADD_NOC_RECVD,
        )?;

        // CaseAdminSubject must be either a valid Operational Node ID or a
        // CASE Authenticated Tag (CAT) — Matter Core spec
        // (`AddNOC`). Anything else (most commonly 0) is reported as
        // `kInvalidAdminSubject` cluster status.
        if !crate::acl::is_node(case_admin_subject) && !crate::acl::is_noc_cat(case_admin_subject) {
            Err(FailSafeErrorCode::InvalidAdminSubject)?;
        }

        // `self.secret_key` was stashed by `add_csr_req`
        Self::check_new_noc(
            &crypto,
            time,
            fabrics,
            &self.root_ca,
            icac,
            noc,
            self.secret_key.reference(),
            buf,
        )?;

        let fabric = fabrics.add(
            &crypto,
            self.secret_key.reference(),
            &self.root_ca,
            noc,
            icac.unwrap_or(&[]),
            Some(CanonAeadKeyRef::try_new(ipk)?),
            vendor_id,
            case_admin_subject,
        )?;

        info!(
            "Added operational fabric with local index {}",
            fabric.fab_idx()
        );

        let State::Armed(ctx) = &mut self.state else {
            // Impossible to be in any other state because otherwise
            // check_state would have failed
            unreachable!();
        };

        ctx.fab_idx = fabric.fab_idx().get();
        self.add_flags(NocFlags::ADD_NOC_RECVD);

        mdns_notif();

        Ok(fabric)
    }

    pub fn breadcrumb(&self) -> u64 {
        self.breadcrumb
    }

    pub fn set_breadcrumb(&mut self, value: u64) {
        self.breadcrumb = value;
    }

    /// The fabric added by `AddNOC` in the current fail-safe context and the
    /// seconds left until expiry; `None` if there is no such fabric.
    pub fn pending_add_noc(&self) -> Option<(NonZeroU8, u16)> {
        let State::Armed(ctx) = &self.state else {
            return None;
        };

        if !ctx.flags.contains(NocFlags::ADD_NOC_RECVD) {
            return None;
        }

        let fab_idx = NonZeroU8::new(ctx.fab_idx)?;

        let secs_left = ctx
            .expires_at()
            .checked_duration_since(Instant::now())
            .map_or(0, |left| left.as_secs().min(u16::MAX as u64) as u16);

        Some((fab_idx, secs_left))
    }

    /// Arm the fail-safe for a fabric resumed from a commissioning handover,
    /// as if `AddNOC` had just been processed for it. `Busy` if already armed.
    pub fn arm_resumed(
        &mut self,
        fab_idx: NonZeroU8,
        timeout_secs: u16,
        breadcrumb: u64,
    ) -> Result<(), FailSafeError> {
        if !matches!(self.state, State::Idle) {
            return Err(FailSafeErrorCode::Busy.into());
        }

        self.state = State::Armed(ArmedCtx::new(
            timeout_secs,
            self.max_cumulative_secs,
            fab_idx.get(),
            NocFlags::ADD_ROOT_CERT_RECVD | NocFlags::ADD_CSR_REQ_RECVD | NocFlags::ADD_NOC_RECVD,
        ));
        self.breadcrumb = breadcrumb;

        Ok(())
    }

    /// Check that a NOC is acceptable for a new fabric: the chain verifies
    /// against `root_ca`, the NOC public key matches `secret_key`, and no
    /// existing fabric has the same fabric ID under the same root.
    #[allow(clippy::too_many_arguments)]
    pub fn check_new_noc<C: Crypto>(
        crypto: &C,
        time: UtcTime,
        fabrics: &Fabrics,
        root_ca: &[u8],
        icac: Option<&[u8]>,
        noc: &[u8],
        secret_key: CanonPkcSecretKeyRef<'_>,
        buf: &mut [u8],
    ) -> Result<(), FailSafeError> {
        let noc_ref = CertRef::new(TLVElement::new(noc));
        let icac_ref = icac.map(|icac| CertRef::new(TLVElement::new(icac)));
        let root_ref = CertRef::new(TLVElement::new(root_ca));

        // Validate the certs first. A chain that doesn't pass
        // signature verification (or that doesn't chain back to the
        // staged root) is reported as `kInvalidNOC` cluster status per
        // Matter Core spec (`AddNOC`).
        Self::validate_certs(crypto, time, &noc_ref, icac_ref.as_ref(), &root_ref, buf)
            .map_err(|_| FailSafeErrorCode::InvalidNoc)?;

        // The NOC's public key must match the public key derived from
        // the most recent `CSRRequest` (Matter Core spec).
        let mut csr_pubkey = crate::crypto::CanonPkcPublicKey::new();
        crypto
            .secret_key(secret_key)?
            .pub_key()?
            .write_canon(&mut csr_pubkey)?;
        if csr_pubkey.access().as_slice() != noc_ref.pubkey()? {
            Err(FailSafeErrorCode::InvalidPublicKey)?;
        }

        // Check that there is no fabric with the same fabric ID and root cert pubkey
        // as the one in the NOC, to avoid adding duplicate fabrics

        let fabric_id = noc_ref.get_fabric_id()?;
        let root_cert_pubkey = root_ref.pubkey()?;

        for fabric in fabrics.iter() {
            if fabric_id == fabric.fabric_id() {
                let f_root_ref = CertRef::new(TLVElement::new(fabric.root_ca()));
                let f_root_pubkey = f_root_ref.pubkey()?;

                if root_cert_pubkey == f_root_pubkey {
                    // A fabric with the same ID and root cert pubkey already exists,
                    // which means that this NOC cannot be accepted
                    Err(FailSafeErrorCode::FabricConflict)?;
                }
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_certs<C: Crypto>(
        crypto: C,
        time: UtcTime,
        noc: &CertRef,
        icac: Option<&CertRef>,
        root: &CertRef,
        buf: &mut [u8],
    ) -> Result<(), FailSafeError> {
        let mut verifier = noc.verify_chain_start(crypto, time);

        if let Some(icac) = icac {
            // If ICAC is present handle it. Reject the case where the
            // commissioner re-uses the RCAC as the ICAC:
            // the spec requires the ICAC to be a separate CA cert
            // (i.e. not self-signed).
            if icac.is_self_signed()? {
                return Err(FailSafeErrorCode::InvalidNoc.into());
            }
            verifier = verifier.add_cert(icac, buf)?;
        }

        Ok(verifier.add_cert(root, buf)?.finalise(buf)?)
    }

    fn get_case_fab_idx(session_mode: &SessionMode) -> Result<NonZeroU8, FailSafeError> {
        if let SessionMode::Case { fab_idx, .. } = session_mode {
            Ok(*fab_idx)
        } else {
            // Only CASE session supported
            Err(FailSafeErrorCode::InvalidAuthentication.into())
        }
    }

    fn check_state(
        &self,
        session_mode: &SessionMode,
        present: NocFlags,
        absent: NocFlags,
        op: NocFlags,
    ) -> Result<(), FailSafeError> {
        if let State::Armed(ctx) = &self.state {
            if matches!(session_mode, SessionMode::PlainText) {
                // Session is plain text
                Err(FailSafeErrorCode::InvalidAuthentication)?;
            }

            if op == NocFlags::UPDATE_NOC_RECVD && !matches!(session_mode, SessionMode::Case { .. })
            {
                // Update NOC requires a CASE session
                Err(FailSafeErrorCode::InvalidAuthentication)?;
            }

            if ctx.fab_idx != session_mode.fab_idx() {
                // Fabric index does not match
                Err(FailSafeErrorCode::ArmedForOtherFabric)?;
            }

            if !ctx.flags.contains(present) {
                // State is not what is expected for that concrete command.
                //
                // Disambiguate "no CSR at all" from "wrong CSR type" per
                // Matter Core spec, `AddNOC` / `UpdateNOC`:
                //   * No `CSRRequest` of either kind seen yet for this
                //     fail-safe context → `kMissingCsr` cluster status.
                //   * A CSR was issued but with the opposite
                //     `isForUpdateNOC` flag from the command being
                //     processed (e.g. `UpdateNOC` after a CSR for
                //     `AddNOC`) → IM `CONSTRAINT_ERROR`.
                let any_csr = ctx
                    .flags
                    .intersects(NocFlags::ADD_CSR_REQ_RECVD | NocFlags::UPDATE_CSR_REQ_RECVD);
                if (op == NocFlags::ADD_NOC_RECVD || op == NocFlags::UPDATE_NOC_RECVD) && !any_csr {
                    Err(FailSafeErrorCode::MissingCsr)?;
                }

                Err(FailSafeErrorCode::OutOfSequence)?;
            }

            if !ctx.flags.intersection(absent).is_empty() {
                // State is not what is expected for that concrete command.
                //
                // Two flavours both surface as IM `CONSTRAINT_ERROR` per
                // Matter Core spec, `AddNOC` / `UpdateNOC`:
                //   * the same `Add`/`UpdateNOC` was already received in
                //     this fail-safe context
                //   * the most recent `CSRRequest` had the wrong
                //     `isForUpdateNOC` flag for the command being
                //     processed (e.g. UpdateNOC after an AddNOC-style CSR)
                Err(FailSafeErrorCode::OutOfSequence)?;
            }
        } else {
            // Fail-safe is not armed
            Err(FailSafeErrorCode::FailSafeRequired)?;
        }

        Ok(())
    }

    fn add_flags(&mut self, flags: NocFlags) {
        match &mut self.state {
            State::Armed(ctx) => ctx.flags |= flags,
            _ => panic!("Not armed"),
        }
    }
}

impl Default for FailSafe {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use core::num::NonZeroU8;

    use crate::cert::gen::VALID_FOREVER;
    use crate::crypto::{test_only_crypto, CanonPkcSecretKey, Crypto, PKC_CANON_SECRET_KEY_LEN};
    use crate::dm::ROOT_ENDPOINT_ID;
    use crate::dm::{ClusterId, EndptId};
    use crate::fabric::tests::{
        add_fabric, mint_icac, mint_noc, mint_noc_for_pubkey, mint_rcac, pubkey_of, TestRcac,
        TEST_IPK,
    };
    use crate::fabric::{FabricErrorCode, FabricPersist, Fabrics, MAX_FABRICS};
    use crate::persist::{MemKv, MemKvBlobStore};
    use crate::session::SessionMode;
    use crate::utils::epoch::UtcTime;

    use super::{Expiry, FailSafe, FailSafeError, FailSafeErrorCode, DEFAULT_FAILSAFE_EXPIRY_SECS};

    fn pase(fab_idx: u8) -> SessionMode {
        SessionMode::Pase { fab_idx }
    }

    fn case(fab_idx: u8) -> SessionMode {
        SessionMode::Case {
            fab_idx: NonZeroU8::new(fab_idx).unwrap(),
            cat_ids: Default::default(),
        }
    }

    fn idx(i: u8) -> NonZeroU8 {
        NonZeroU8::new(i).unwrap()
    }

    /// A UTC time inside the validity window of every minted certificate.
    fn now() -> UtcTime {
        UtcTime::Reliable(VALID_FOREVER.not_before as u64 * 1_000_000)
    }

    fn code<T>(r: Result<T, FailSafeError>) -> FailSafeErrorCode {
        r.err().expect("expected an error").code()
    }

    /// Arm a fresh fail-safe over `session_mode` with the default expiry.
    fn armed(session_mode: &SessionMode) -> FailSafe {
        let mut fs = FailSafe::new();
        fs.arm(DEFAULT_FAILSAFE_EXPIRY_SECS, 0, session_mode, false)
            .unwrap();
        fs
    }

    /// Stage `rcac` via `AddTrustedRootCertificate`, then issue an `AddNOC`-style
    /// CSR and return the generated secret key.
    fn stage_root_and_csr<C: Crypto>(
        crypto: &C,
        fs: &mut FailSafe,
        session_mode: &SessionMode,
        rcac: &TestRcac,
    ) -> CanonPkcSecretKey {
        let mut buf = [0u8; 1024];
        fs.add_trusted_root_cert(crypto, now(), session_mode, &rcac.cert, &mut buf)
            .unwrap();

        CanonPkcSecretKey::new_from_ref(fs.add_csr_req(crypto, session_mode).unwrap())
    }

    /// Drive the full `AddNOC` flow over PASE for a new fabric with
    /// `fabric_id` / `node_id`, returning the staged RCAC and the local index
    /// of the pending fabric.
    fn add_noc_flow<C: Crypto>(
        crypto: &C,
        fs: &mut FailSafe,
        fabrics: &mut Fabrics,
        fabric_id: u64,
        node_id: u64,
    ) -> (TestRcac, NonZeroU8) {
        let rcac = mint_rcac(crypto, fabric_id, 0x77);
        let key = stage_root_and_csr(crypto, fs, &pase(0), &rcac);
        let noc = mint_noc_for_pubkey(
            crypto,
            &rcac,
            true,
            pubkey_of(crypto, key.reference()).reference(),
            node_id,
        );

        let mut buf = [0u8; 1024];
        let fab_idx = fs
            .add_noc(
                crypto,
                now(),
                fabrics,
                &pase(0),
                0xfff1,
                None,
                &noc,
                &TEST_IPK,
                node_id,
                &mut buf,
                || {},
            )
            .unwrap()
            .fab_idx();

        (rcac, fab_idx)
    }

    /// The deadlines the timeout checks sleep until: the fail-safe's while armed,
    /// the commissioning window's while open.
    #[test]
    fn expiry_deadlines() {
        use crate::utils::timers::{Duration, Instant};

        let mut fs = FailSafe::new();
        assert_eq!(fs.expires_at(), None);

        let before = Instant::now();
        fs = armed(&pase(0));
        let expires_at = fs.expires_at().unwrap();
        assert!(expires_at >= before + Duration::from_secs(DEFAULT_FAILSAFE_EXPIRY_SECS as u64));
        assert!(
            expires_at <= Instant::now() + Duration::from_secs(DEFAULT_FAILSAFE_EXPIRY_SECS as u64)
        );
    }

    /// A context ends at most `MaxCumulativeFailsafeSeconds` after it was
    /// created: re-arming does not move that end, and a new limit only applies
    /// to the contexts created after it.
    #[test]
    fn rearming_does_not_extend_the_cumulative_lifetime() {
        use crate::utils::timers::{Duration, Instant};

        let mut fs = FailSafe::new();
        fs.set_max_cumulative_secs(10);

        let before = Instant::now();
        fs.arm(60, 0, &pase(0), false).unwrap();
        let after = Instant::now();

        let cumulative_end = fs.expires_at().unwrap();
        assert!(cumulative_end >= before + Duration::from_secs(10));
        assert!(cumulative_end <= after + Duration::from_secs(10));

        fs.arm(60, 0, &pase(0), false).unwrap();
        assert_eq!(fs.expires_at(), Some(cumulative_end));

        fs.set_max_cumulative_secs(1000);
        fs.arm(60, 0, &pase(0), false).unwrap();
        assert_eq!(fs.expires_at(), Some(cumulative_end));

        // A shorter armed timeout still ends the context first
        fs.arm(1, 0, &pase(0), false).unwrap();
        assert!(fs.expires_at().unwrap() < cumulative_end);
    }

    #[test]
    fn new_and_init_are_idle() {
        use crate::utils::init::InitMaybeUninit;

        let mut init = core::mem::MaybeUninit::<FailSafe>::uninit();
        let init = init.init_with(FailSafe::init());

        for fs in [&FailSafe::new(), &FailSafe::default(), &*init] {
            assert!(!fs.is_armed());
            assert!(!fs.is_armed_for(0));
            assert!(!fs.has_pending_noc_for(idx(1)));
            assert_eq!(fs.breadcrumb(), 0);
            assert!(fs.pending_root_ca().is_none());
            assert!(fs.pending_add_noc().is_none());
            assert_eq!(
                code(fs.check_armed(&pase(0))),
                FailSafeErrorCode::FailSafeRequired
            );
            assert_eq!(
                code(fs.check_armed(&case(1))),
                FailSafeErrorCode::FailSafeRequired
            );
        }
    }

    #[test]
    fn arm_over_pase_from_idle() {
        let mut fs = FailSafe::new();
        fs.arm(60, 7, &pase(0), false).unwrap();

        assert!(fs.is_armed());
        assert!(fs.is_armed_for(0));
        assert!(!fs.is_armed_for(1));
        assert!(!fs.has_pending_noc_for(idx(1)));
        assert_eq!(fs.breadcrumb(), 7);
        assert!(fs.pending_root_ca().is_none());
        assert!(fs.pending_add_noc().is_none());

        fs.check_armed(&pase(0)).unwrap();
        assert_eq!(
            code(fs.check_armed(&case(1))),
            FailSafeErrorCode::ArmedForOtherFabric
        );
        assert_eq!(
            code(fs.check_armed(&pase(1))),
            FailSafeErrorCode::ArmedForOtherFabric
        );
        assert_eq!(
            code(fs.check_armed(&SessionMode::PlainText)),
            FailSafeErrorCode::InvalidAuthentication
        );
    }

    #[test]
    fn arm_over_case_from_idle() {
        let mut fs = FailSafe::new();
        fs.arm(60, 1, &case(2), false).unwrap();

        assert!(fs.is_armed());
        assert!(fs.is_armed_for(2));
        assert!(!fs.is_armed_for(0));
        assert_eq!(fs.breadcrumb(), 1);

        fs.check_armed(&case(2)).unwrap();
        assert_eq!(
            code(fs.check_armed(&case(1))),
            FailSafeErrorCode::ArmedForOtherFabric
        );
        assert_eq!(
            code(fs.check_armed(&pase(0))),
            FailSafeErrorCode::ArmedForOtherFabric
        );
    }

    #[test]
    fn arm_rejects_plaintext_sessions() {
        let mut fs = FailSafe::new();

        assert_eq!(
            code(fs.arm(60, 1, &SessionMode::PlainText, false)),
            FailSafeErrorCode::InvalidAuthentication
        );
        assert!(!fs.is_armed());
        assert_eq!(fs.breadcrumb(), 0);
    }

    #[test]
    fn arm_over_case_with_open_commissioning_window_is_busy() {
        let mut fs = FailSafe::new();
        assert_eq!(code(fs.arm(60, 1, &case(1), true)), FailSafeErrorCode::Busy);
        assert!(!fs.is_armed());

        // PASE arming is fine while the window is open
        fs.arm(60, 1, &pase(0), true).unwrap();
        assert!(fs.is_armed_for(0));
    }

    #[test]
    fn rearm_from_same_session_extends_and_updates_breadcrumb() {
        let mut fs = FailSafe::new();
        fs.arm(60, 1, &pase(0), false).unwrap();
        fs.arm(120, 2, &pase(0), false).unwrap();

        assert!(fs.is_armed_for(0));
        assert_eq!(fs.breadcrumb(), 2);

        // A commissioning window opened meanwhile does not affect re-arming
        let mut fs = FailSafe::new();
        fs.arm(60, 1, &case(1), false).unwrap();
        fs.arm(60, 3, &case(1), true).unwrap();
        assert!(fs.is_armed_for(1));
        assert_eq!(fs.breadcrumb(), 3);
    }

    #[test]
    fn rearm_from_other_session_is_rejected() {
        let mut fs = FailSafe::new();
        fs.arm(60, 1, &pase(0), false).unwrap();

        assert_eq!(
            code(fs.arm(60, 2, &case(1), false)),
            FailSafeErrorCode::ArmedForOtherFabric
        );
        assert_eq!(
            code(fs.arm(60, 2, &SessionMode::PlainText, false)),
            FailSafeErrorCode::InvalidAuthentication
        );

        assert!(fs.is_armed_for(0));
        assert_eq!(fs.breadcrumb(), 1);

        let mut fs = FailSafe::new();
        fs.arm(60, 1, &case(1), false).unwrap();
        assert_eq!(
            code(fs.arm(60, 2, &case(2), false)),
            FailSafeErrorCode::ArmedForOtherFabric
        );
        assert!(fs.is_armed_for(1));
    }

    #[test]
    fn rearm_with_zero_timeout_disarms() {
        let mut fs = FailSafe::new();
        fs.arm(60, 5, &case(1), false).unwrap();

        fs.arm(0, 9, &case(1), false).unwrap();

        assert!(!fs.is_armed());
        assert_eq!(fs.breadcrumb(), 0);
    }

    #[test]
    fn arm_from_idle_with_zero_timeout_is_a_noop() {
        let mut fs = FailSafe::new();
        fs.set_breadcrumb(3);
        fs.arm(0, 5, &pase(0), false).unwrap();
        assert!(!fs.is_armed());
        assert_eq!(fs.breadcrumb(), 3);

        // The session checks still apply
        assert_eq!(
            fs.arm(0, 5, &SessionMode::PlainText, false)
                .unwrap_err()
                .code(),
            FailSafeErrorCode::InvalidAuthentication
        );
    }

    /// The `(endpoint, cluster)` notifications an expiry emits.
    fn expected_expiry_changes() -> std::vec::Vec<(EndptId, ClusterId)> {
        std::vec![(ROOT_ENDPOINT_ID, super::OPERATIONAL_CREDENTIALS_CLUSTER_ID,)]
    }

    #[test]
    fn check_failsafe_timeout_before_expiry_is_a_noop() {
        let mut fs = armed(&pase(0));
        let mut fabrics = Fabrics::new();
        let kv = MemKv::new(MemKvBlobStore::default());
        let mut mdns = 0;

        let removed = fs.check_failsafe_timeout(
            &mut fabrics,
            || panic!("no removal expected"),
            &kv,
            || mdns += 1,
            |_, _| panic!("no change expected"),
        );

        assert_eq!(removed, None);
        assert!(fs.is_armed_for(0));
        assert_eq!(mdns, 0);

        // Nor does it do anything when idle
        let mut fs = FailSafe::new();
        let removed = fs.check_failsafe_timeout(
            &mut fabrics,
            || panic!("no removal expected"),
            &kv,
            || mdns += 1,
            |_, _| panic!("no change expected"),
        );
        assert_eq!(removed, None);
        assert_eq!(mdns, 0);
    }

    #[test]
    fn disarm_requires_case_session_matching_the_armed_fabric() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        add_fabric(&crypto, &mut fabrics, 0xa, 0x1a);

        // Not armed
        let mut fs = FailSafe::new();
        assert_eq!(
            code(fs.disarm(&case(1), &mut fabrics)),
            FailSafeErrorCode::FailSafeRequired
        );

        // Armed over PASE: PASE cannot disarm, nor can a CASE session of
        // another fabric
        let mut fs = armed(&pase(0));
        assert_eq!(
            code(fs.disarm(&pase(0), &mut fabrics)),
            FailSafeErrorCode::InvalidAuthentication
        );
        assert_eq!(
            code(fs.disarm(&case(1), &mut fabrics)),
            FailSafeErrorCode::ArmedForOtherFabric
        );
        assert!(fs.is_armed_for(0));

        // Armed over CASE for a fabric that is not in the table
        let mut fs = armed(&case(2));
        assert_eq!(
            code(fs.disarm(&case(2), &mut fabrics)),
            FailSafeErrorCode::Fabric(FabricErrorCode::NotFound)
        );
        assert!(fs.is_armed_for(2));

        // Armed over CASE for an existing fabric
        let mut fs = FailSafe::new();
        fs.arm(60, 4, &case(1), false).unwrap();
        let fabric = fs.disarm(&case(1), &mut fabrics).unwrap();
        assert_eq!(fabric.fab_idx(), idx(1));
        assert!(!fs.is_armed());
        assert_eq!(fs.breadcrumb(), 0);
    }

    #[test]
    fn breadcrumb_is_settable_and_reset_on_arm_and_disarm() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        add_fabric(&crypto, &mut fabrics, 0xa, 0x1a);

        let mut fs = FailSafe::new();
        fs.set_breadcrumb(42);
        assert_eq!(fs.breadcrumb(), 42);

        fs.arm(60, 7, &case(1), false).unwrap();
        assert_eq!(fs.breadcrumb(), 7);

        fs.set_breadcrumb(99);
        assert_eq!(fs.breadcrumb(), 99);

        fs.disarm(&case(1), &mut fabrics).unwrap();
        assert_eq!(fs.breadcrumb(), 0);
    }

    #[test]
    fn add_trusted_root_cert_stages_a_pending_root_ca() {
        let crypto = test_only_crypto();
        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let mut buf = [0u8; 1024];

        // Not armed
        let mut fs = FailSafe::new();
        assert_eq!(
            code(fs.add_trusted_root_cert(&crypto, now(), &pase(0), &rcac.cert, &mut buf)),
            FailSafeErrorCode::FailSafeRequired
        );

        let mut fs = armed(&pase(0));

        // Wrong session
        assert_eq!(
            code(fs.add_trusted_root_cert(&crypto, now(), &case(1), &rcac.cert, &mut buf)),
            FailSafeErrorCode::ArmedForOtherFabric
        );

        // Garbage and non-self-signed certs are INVALID_COMMAND
        assert_eq!(
            code(fs.add_trusted_root_cert(&crypto, now(), &pase(0), &[1, 2, 3], &mut buf)),
            FailSafeErrorCode::InvalidRootCert
        );
        let icac = mint_icac(&crypto, &rcac);
        assert_eq!(
            code(fs.add_trusted_root_cert(&crypto, now(), &pase(0), &icac.cert, &mut buf)),
            FailSafeErrorCode::InvalidRootCert
        );
        assert!(fs.pending_root_ca().is_none());

        fs.add_trusted_root_cert(&crypto, now(), &pase(0), &rcac.cert, &mut buf)
            .unwrap();
        assert_eq!(fs.pending_root_ca(), Some(rcac.cert.as_slice()));

        // Only once per fail-safe context
        assert_eq!(
            code(fs.add_trusted_root_cert(&crypto, now(), &pase(0), &rcac.cert, &mut buf)),
            FailSafeErrorCode::OutOfSequence
        );
        assert_eq!(fs.pending_root_ca(), Some(rcac.cert.as_slice()));
    }

    #[test]
    fn drop_pending_root_ca_keeps_a_root_bound_by_add_noc() {
        let crypto = test_only_crypto();
        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let mut buf = [0u8; 1024];

        // An unbound root is dropped, the fail-safe stays armed, and a second
        // root is still refused
        let mut fs = armed(&pase(0));
        fs.add_trusted_root_cert(&crypto, now(), &pase(0), &rcac.cert, &mut buf)
            .unwrap();
        fs.drop_pending_root_ca();
        assert!(fs.pending_root_ca().is_none());
        assert!(fs.is_armed());
        assert_eq!(
            code(fs.add_trusted_root_cert(&crypto, now(), &pase(0), &rcac.cert, &mut buf)),
            FailSafeErrorCode::OutOfSequence
        );

        // A root that `AddNOC` bound to the pending fabric stays
        let mut fabrics = Fabrics::new();
        let mut fs = armed(&pase(0));
        let (rcac, _) = add_noc_flow(&crypto, &mut fs, &mut fabrics, 0xfab, 0x1234);
        fs.drop_pending_root_ca();
        assert_eq!(fs.root_ca.as_slice(), rcac.cert.as_slice());
    }

    #[test]
    fn add_csr_req_is_once_per_context_and_pase_cannot_update() {
        let crypto = test_only_crypto();

        let mut fs = FailSafe::new();
        assert_eq!(
            code(fs.add_csr_req(&crypto, &pase(0))),
            FailSafeErrorCode::FailSafeRequired
        );

        let mut fs = armed(&pase(0));
        assert_eq!(
            code(fs.add_csr_req(&crypto, &case(1))),
            FailSafeErrorCode::ArmedForOtherFabric
        );

        let key = CanonPkcSecretKey::new_from_ref(fs.add_csr_req(&crypto, &pase(0)).unwrap());
        assert_ne!(key.access(), &[0u8; PKC_CANON_SECRET_KEY_LEN]);

        assert_eq!(
            code(fs.add_csr_req(&crypto, &pase(0))),
            FailSafeErrorCode::OutOfSequence
        );
        assert_eq!(
            code(fs.update_csr_req(&crypto, &pase(0))),
            FailSafeErrorCode::InvalidAuthentication
        );
    }

    #[test]
    fn update_csr_req_over_case_is_once_per_context() {
        let crypto = test_only_crypto();

        let mut fs = armed(&case(1));
        assert_eq!(
            code(fs.update_csr_req(&crypto, &case(2))),
            FailSafeErrorCode::ArmedForOtherFabric
        );

        let key = CanonPkcSecretKey::new_from_ref(fs.update_csr_req(&crypto, &case(1)).unwrap());
        assert_ne!(key.access(), &[0u8; PKC_CANON_SECRET_KEY_LEN]);

        assert_eq!(
            code(fs.update_csr_req(&crypto, &case(1))),
            FailSafeErrorCode::OutOfSequence
        );
        assert_eq!(
            code(fs.add_csr_req(&crypto, &case(1))),
            FailSafeErrorCode::OutOfSequence
        );
    }

    #[test]
    fn noc_command_ordering_matrix() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        add_fabric(&crypto, &mut fabrics, 0xa, 0x1a);
        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let mut buf = [0u8; 1024];

        // AddNOC on an armed context that has seen no CSR at all
        let mut fs = armed(&pase(0));
        fs.add_trusted_root_cert(&crypto, now(), &pase(0), &rcac.cert, &mut buf)
            .unwrap();
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &[],
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::MissingCsr
        );

        // AddNOC after a CSR but without a trusted root
        let mut fs = armed(&pase(0));
        fs.add_csr_req(&crypto, &pase(0)).unwrap();
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &[],
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::OutOfSequence
        );

        // UpdateNOC over PASE is never allowed
        assert_eq!(
            code(fs.update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                None,
                &[],
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::InvalidAuthentication
        );

        // UpdateNOC over CASE without any CSR
        let mut fs = armed(&case(1));
        assert_eq!(
            code(fs.update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(1),
                None,
                &[],
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::MissingCsr
        );

        // UpdateNOC over CASE after an AddNOC-style CSR
        fs.add_csr_req(&crypto, &case(1)).unwrap();
        assert_eq!(
            code(fs.update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(1),
                None,
                &[],
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::OutOfSequence
        );

        // AddNOC over CASE after an UpdateNOC-style CSR
        let mut fs = armed(&case(1));
        fs.update_csr_req(&crypto, &case(1)).unwrap();
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(1),
                0xfff1,
                None,
                &[],
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::OutOfSequence
        );

        // A trusted root staged in an UpdateNOC context blocks UpdateNOC
        fs.add_trusted_root_cert(&crypto, now(), &case(1), &rcac.cert, &mut buf)
            .unwrap();
        assert_eq!(
            code(fs.update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(1),
                None,
                &[],
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::OutOfSequence
        );

        // Nothing is allowed from another session
        assert_eq!(
            code(fs.update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(2),
                None,
                &[],
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::ArmedForOtherFabric
        );
    }

    #[test]
    fn add_noc_creates_a_pending_fabric() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        let mut fs = armed(&pase(0));

        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let key = stage_root_and_csr(&crypto, &mut fs, &pase(0), &rcac);
        assert!(fs.pending_root_ca().is_some());

        let noc = mint_noc_for_pubkey(
            &crypto,
            &rcac,
            true,
            pubkey_of(&crypto, key.reference()).reference(),
            0x1234,
        );

        let mut buf = [0u8; 1024];
        let mut mdns = 0;
        let fabric = fs
            .add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &noc,
                &TEST_IPK,
                0x1a,
                &mut buf,
                || mdns += 1,
            )
            .unwrap();

        assert_eq!(mdns, 1);
        assert_eq!(fabric.fab_idx(), idx(1));
        assert_eq!(fabric.node_id(), 0x1234);
        assert_eq!(fabric.fabric_id(), 0xfab);
        assert_eq!(fabric.vendor_id(), 0xfff1);
        assert_eq!(fabric.root_ca(), rcac.cert.as_slice());
        assert_eq!(fabric.noc(), noc.as_slice());
        assert!(fabric.icac().is_empty());
        assert_eq!(fabric.secret_key().access(), key.access());
        assert_eq!(
            fabric.ipks().dest_id_keyset().epoch_key().access(),
            &TEST_IPK
        );
        assert_eq!(fabric.acl().len(), 1);

        // The context now follows the new fabric
        assert!(fs.is_armed_for(1));
        assert!(!fs.is_armed_for(0));
        assert!(fs.has_pending_noc_for(idx(1)));
        assert!(!fs.has_pending_noc_for(idx(2)));
        assert!(fs.pending_root_ca().is_none());
        let (fab_idx, secs_left) = fs.pending_add_noc().unwrap();
        assert_eq!(fab_idx, idx(1));
        assert!(secs_left <= DEFAULT_FAILSAFE_EXPIRY_SECS);
        assert!(secs_left > 0);

        // The PASE session is expected to be upgraded to the new fabric
        assert_eq!(
            code(fs.check_armed(&pase(0))),
            FailSafeErrorCode::ArmedForOtherFabric
        );
        fs.check_armed(&pase(1)).unwrap();

        // Only one AddNOC per context
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(1),
                0xfff1,
                None,
                &noc,
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::OutOfSequence
        );
        assert_eq!(
            code(fs.add_csr_req(&crypto, &pase(1))),
            FailSafeErrorCode::OutOfSequence
        );
        assert_eq!(fabrics.iter().count(), 1);
    }

    #[test]
    fn add_noc_with_icac() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        let mut fs = armed(&pase(0));

        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let icac = mint_icac(&crypto, &rcac);
        let key = stage_root_and_csr(&crypto, &mut fs, &pase(0), &rcac);
        let noc = mint_noc_for_pubkey(
            &crypto,
            &icac,
            false,
            pubkey_of(&crypto, key.reference()).reference(),
            0x1234,
        );

        let mut buf = [0u8; 1024];
        let fabric = fs
            .add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                Some(&icac.cert),
                &noc,
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {},
            )
            .unwrap();

        assert_eq!(fabric.icac(), icac.cert.as_slice());
        assert_eq!(fabric.node_id(), 0x1234);

        // Passing the RCAC itself as the ICAC is rejected
        let mut fs = armed(&pase(0));
        let key = stage_root_and_csr(&crypto, &mut fs, &pase(0), &rcac);
        let noc = mint_noc_for_pubkey(
            &crypto,
            &rcac,
            true,
            pubkey_of(&crypto, key.reference()).reference(),
            0x1235,
        );
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut Fabrics::new(),
                &pase(0),
                0xfff1,
                Some(&rcac.cert),
                &noc,
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::InvalidNoc
        );
    }

    #[test]
    fn add_noc_rejects_bad_admin_subject_key_mismatch_and_foreign_chains() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        let mut buf = [0u8; 1024];

        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let mut fs = armed(&pase(0));
        let key = stage_root_and_csr(&crypto, &mut fs, &pase(0), &rcac);
        let pubkey = pubkey_of(&crypto, key.reference());
        let noc = mint_noc_for_pubkey(&crypto, &rcac, true, pubkey.reference(), 0x1234);

        // CaseAdminSubject must be a node ID or a CAT
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &noc,
                &TEST_IPK,
                0,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::InvalidAdminSubject
        );

        // A NOC for some other key than the CSR's
        let other_noc = mint_noc(&crypto, &rcac, true, 0x1234);
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &other_noc.cert,
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::InvalidPublicKey
        );

        // A NOC not chaining to the staged root
        let other_rcac = mint_rcac(&crypto, 0xfab, 0x78);
        let foreign_noc =
            mint_noc_for_pubkey(&crypto, &other_rcac, true, pubkey.reference(), 0x1234);
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &foreign_noc,
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::InvalidNoc
        );

        // A malformed IPK
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &noc,
                &TEST_IPK[..15],
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::Crypto
        );

        // None of the failures consumed the context or added a fabric
        assert!(fs.is_armed_for(0));
        assert!(fs.pending_root_ca().is_some());
        assert!(fs.pending_add_noc().is_none());
        assert_eq!(fabrics.iter().count(), 0);

        // A CAT admin subject is accepted
        fs.add_noc(
            &crypto,
            now(),
            &mut fabrics,
            &pase(0),
            0xfff1,
            None,
            &noc,
            &TEST_IPK,
            0xffff_fffd_0001_0001,
            &mut buf,
            || {},
        )
        .unwrap();
        assert_eq!(fabrics.iter().count(), 1);
    }

    #[test]
    fn add_noc_rejects_duplicate_fabric_and_full_table() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        let mut buf = [0u8; 1024];

        // A fabric with the same fabric ID under the same root already exists
        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let existing = mint_noc(&crypto, &rcac, true, 0x1111);
        fabrics
            .add(
                &crypto,
                existing.key.reference(),
                &rcac.cert,
                &existing.cert,
                &[],
                Some(crate::crypto::CanonAeadKeyRef::new(&TEST_IPK)),
                0xfff1,
                0x1111,
            )
            .unwrap();

        let mut fs = armed(&pase(0));
        let key = stage_root_and_csr(&crypto, &mut fs, &pase(0), &rcac);
        let noc = mint_noc_for_pubkey(
            &crypto,
            &rcac,
            true,
            pubkey_of(&crypto, key.reference()).reference(),
            0x2222,
        );
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &noc,
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::FabricConflict
        );
        assert_eq!(fabrics.iter().count(), 1);

        // Same fabric ID under a different root is a different fabric
        let mut fabrics = Fabrics::new();
        for i in 0..MAX_FABRICS as u64 {
            add_fabric(&crypto, &mut fabrics, 0x100 + i, 0x200 + i);
        }
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(0),
                0xfff1,
                None,
                &noc,
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::Fabric(FabricErrorCode::FabricTableFull)
        );
        assert_eq!(fabrics.iter().count(), MAX_FABRICS);
        assert!(fs.pending_add_noc().is_none());
    }

    #[test]
    fn update_noc_replaces_the_fabric_noc() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        let mut buf = [0u8; 1024];

        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let original = mint_noc(&crypto, &rcac, true, 0x1111);
        fabrics
            .add(
                &crypto,
                original.key.reference(),
                &rcac.cert,
                &original.cert,
                &[],
                Some(crate::crypto::CanonAeadKeyRef::new(&TEST_IPK)),
                0xfff1,
                0x1111,
            )
            .unwrap();
        fabrics.update_label(idx(1), "home").unwrap();

        let mut fs = armed(&case(1));
        let key = CanonPkcSecretKey::new_from_ref(fs.update_csr_req(&crypto, &case(1)).unwrap());
        let pubkey = pubkey_of(&crypto, key.reference());

        // A NOC for some other key than the CSR's
        assert_eq!(
            code(fs.update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(1),
                None,
                &original.cert,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::InvalidPublicKey
        );

        // A NOC not chaining to the fabric's root
        let other_rcac = mint_rcac(&crypto, 0xfab, 0x78);
        let foreign = mint_noc_for_pubkey(&crypto, &other_rcac, true, pubkey.reference(), 0x2222);
        assert_eq!(
            code(fs.update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(1),
                None,
                &foreign,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::InvalidNoc
        );
        assert_eq!(fabrics.get(idx(1)).unwrap().node_id(), 0x1111);
        assert!(!fs.has_pending_noc_for(idx(1)));

        let noc = mint_noc_for_pubkey(&crypto, &rcac, true, pubkey.reference(), 0x2222);
        let mut mdns = 0;
        let fabric = fs
            .update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(1),
                None,
                &noc,
                &mut buf,
                || mdns += 1,
            )
            .unwrap();

        assert_eq!(mdns, 1);
        assert_eq!(fabric.fab_idx(), idx(1));
        assert_eq!(fabric.node_id(), 0x2222);
        assert_eq!(fabric.noc(), noc.as_slice());
        assert_eq!(fabric.secret_key().access(), key.access());
        assert_eq!(fabric.root_ca(), rcac.cert.as_slice());
        assert_eq!(fabric.label(), "home");

        assert!(fs.is_armed_for(1));
        assert!(fs.has_pending_noc_for(idx(1)));
        // Only `AddNOC` reports a pending fabric
        assert!(fs.pending_add_noc().is_none());
        assert!(fs.pending_root_ca().is_none());

        // Only one UpdateNOC per context
        assert_eq!(
            code(fs.update_noc(
                &crypto,
                now(),
                &mut fabrics,
                &case(1),
                None,
                &noc,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::OutOfSequence
        );
    }

    #[test]
    fn expire_when_idle_is_a_noop() {
        let mut fs = FailSafe::new();
        fs.set_breadcrumb(5);

        let removed = fs.expire(
            &mut Fabrics::new(),
            || {},
            MemKv::new(MemKvBlobStore::default()),
            || panic!("no mdns notification expected"),
            |_, _| panic!("no change expected"),
        );

        assert_eq!(removed, None);
        assert_eq!(fs.breadcrumb(), 5);
    }

    #[test]
    fn expire_drops_a_fabric_pending_from_add_noc() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        let mut fs = armed(&pase(0));
        fs.set_breadcrumb(3);

        let (_, fab_idx) = add_noc_flow(&crypto, &mut fs, &mut fabrics, 0xfab, 0x1234);
        assert_eq!(fab_idx, idx(1));
        assert!(fabrics.get(idx(1)).is_some());

        let mut mdns = 0;
        let mut changes = std::vec::Vec::new();
        let removed = fs.expire(
            &mut fabrics,
            || {},
            MemKv::new(MemKvBlobStore::default()),
            || mdns += 1,
            |ep, cl| changes.push((ep, cl)),
        );

        assert_eq!(
            removed,
            Some(Expiry {
                removed_fabric: Some(idx(1))
            })
        );
        assert!(fabrics.get(idx(1)).is_none());
        assert_eq!(fabrics.iter().count(), 0);
        assert!(!fs.is_armed());
        assert_eq!(fs.breadcrumb(), 0);
        assert!(fs.pending_add_noc().is_none());
        assert_eq!(mdns, 1);
        assert_eq!(changes, expected_expiry_changes());
    }

    #[test]
    fn expire_restores_a_persisted_fabric_after_update_noc() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        let mut buf = [0u8; 1024];

        let rcac = mint_rcac(&crypto, 0xfab, 0x77);
        let original = mint_noc(&crypto, &rcac, true, 0x1111);
        fabrics
            .add(
                &crypto,
                original.key.reference(),
                &rcac.cert,
                &original.cert,
                &[],
                Some(crate::crypto::CanonAeadKeyRef::new(&TEST_IPK)),
                0xfff1,
                0x1111,
            )
            .unwrap();
        fabrics.update_label(idx(1), "home").unwrap();

        let kv = MemKv::new(MemKvBlobStore::default());
        FabricPersist::new(&kv)
            .store(fabrics.get(idx(1)).unwrap())
            .unwrap();

        let mut fs = armed(&case(1));
        let key = CanonPkcSecretKey::new_from_ref(fs.update_csr_req(&crypto, &case(1)).unwrap());
        let noc = mint_noc_for_pubkey(
            &crypto,
            &rcac,
            true,
            pubkey_of(&crypto, key.reference()).reference(),
            0x2222,
        );
        fs.update_noc(
            &crypto,
            now(),
            &mut fabrics,
            &case(1),
            None,
            &noc,
            &mut buf,
            || {},
        )
        .unwrap();
        assert_eq!(fabrics.get(idx(1)).unwrap().node_id(), 0x2222);

        let removed = fs.expire(&mut fabrics, || {}, &kv, || {}, |_, _| {});

        // The fabric is resurrected from storage rather than removed
        assert_eq!(
            removed,
            Some(Expiry {
                removed_fabric: None
            })
        );
        let fabric = fabrics.get(idx(1)).unwrap();
        assert_eq!(fabric.node_id(), 0x1111);
        assert_eq!(fabric.noc(), original.cert.as_slice());
        assert_eq!(fabric.secret_key().access(), original.key.access());
        assert_eq!(fabric.label(), "home");
        assert!(!fs.is_armed());
    }

    #[test]
    fn expire_of_a_context_without_pending_noc_keeps_fabrics() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        add_fabric(&crypto, &mut fabrics, 0xa, 0x1a);

        let kv = MemKv::new(MemKvBlobStore::default());
        FabricPersist::new(&kv)
            .store(fabrics.get(idx(1)).unwrap())
            .unwrap();

        // Armed over CASE for fabric 1 but nothing staged: the fabric is
        // reloaded from its persisted copy and reported as kept
        let mut fs = armed(&case(1));
        let removed = fs.expire(&mut fabrics, || {}, &kv, || {}, |_, _| {});
        assert_eq!(
            removed,
            Some(Expiry {
                removed_fabric: None
            })
        );
        assert_eq!(fabrics.get(idx(1)).unwrap().node_id(), 0x1a);

        // Armed over PASE with no fabric involved: nothing to roll back
        let mut fs = armed(&pase(0));
        let removed = fs.expire(&mut fabrics, || {}, &kv, || {}, |_, _| {});
        assert_eq!(
            removed,
            Some(Expiry {
                removed_fabric: None
            })
        );
        assert_eq!(fabrics.iter().count(), 1);
    }

    #[test]
    fn expire_after_the_fabric_was_removed() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        add_fabric(&crypto, &mut fabrics, 0xa, 0x1a);

        // Its copy in storage could not be removed
        let kv = MemKv::new(MemKvBlobStore::default());
        FabricPersist::new(&kv)
            .store(fabrics.get(idx(1)).unwrap())
            .unwrap();

        let mut fs = armed(&case(1));
        fabrics.remove(idx(1)).unwrap();

        let expiry = fs.expire(&mut fabrics, || {}, &kv, || {}, |_, _| {});

        // The removal was reported when it happened
        assert_eq!(
            expiry,
            Some(Expiry {
                removed_fabric: None
            })
        );
        assert!(!fs.is_armed());
        assert!(fabrics.get(idx(1)).is_none());
    }

    #[test]
    fn expire_removes_the_pase_sessions_only_when_armed() {
        let mut removals = 0;

        let mut fs = armed(&pase(0));
        fs.expire(
            &mut Fabrics::new(),
            || removals += 1,
            MemKv::new(MemKvBlobStore::default()),
            || {},
            |_, _| {},
        );
        assert_eq!(removals, 1);

        // Not armed anymore
        fs.expire(
            &mut Fabrics::new(),
            || removals += 1,
            MemKv::new(MemKvBlobStore::default()),
            || {},
            |_, _| {},
        );
        assert_eq!(removals, 1);
    }

    #[test]
    fn arm_resumed_behaves_like_a_context_after_add_noc() {
        let crypto = test_only_crypto();
        let mut fabrics = Fabrics::new();
        let mut buf = [0u8; 1024];

        let mut fs = FailSafe::new();
        fs.arm_resumed(idx(3), 30, 11).unwrap();

        assert!(fs.is_armed_for(3));
        assert!(fs.has_pending_noc_for(idx(3)));
        assert_eq!(fs.breadcrumb(), 11);
        let (fab_idx, secs_left) = fs.pending_add_noc().unwrap();
        assert_eq!(fab_idx, idx(3));
        assert!(secs_left <= 30);
        // No root cert bytes were staged, so none is pending
        assert!(fs.pending_root_ca().is_none());

        // Already armed
        assert_eq!(
            code(fs.arm_resumed(idx(4), 30, 12)),
            FailSafeErrorCode::Busy
        );
        assert!(fs.is_armed_for(3));

        // The NOC commands are consumed, exactly as after a real AddNOC
        assert_eq!(
            code(fs.add_csr_req(&crypto, &pase(3))),
            FailSafeErrorCode::OutOfSequence
        );
        assert_eq!(
            code(fs.add_noc(
                &crypto,
                now(),
                &mut fabrics,
                &pase(3),
                0xfff1,
                None,
                &[],
                &TEST_IPK,
                0x1a,
                &mut buf,
                || {}
            )),
            FailSafeErrorCode::OutOfSequence
        );

        // Re-arming from the same session and disarming work as usual
        fs.arm(60, 13, &pase(3), false).unwrap();
        assert_eq!(fs.breadcrumb(), 13);
        fs.arm(0, 0, &pase(3), false).unwrap();
        assert!(!fs.is_armed());

        // Arming normally after that is fine again
        fs.arm_resumed(idx(4), 30, 12).unwrap();
        assert!(fs.is_armed_for(4));
    }

    mod error {
        use crate::cert::{CertError, CertErrorCode};
        use crate::crypto::{CryptoError, CryptoErrorCode};
        use crate::fabric::{FabricError, FabricErrorCode};

        use crate::dm::{DmError, DmErrorCode};
        use crate::fabric::FABRIC_ERROR_CODES;
        use crate::im::ImStatusErrorCode;

        use super::super::{FailSafeError, FailSafeErrorCode};

        #[test]
        fn code_is_one_byte() {
            // `Fabric` is the only variant with data, so the compiler can give
            // the fabric codes values that the other codes do not use
            assert_eq!(core::mem::size_of::<FailSafeErrorCode>(), 1);
        }

        #[test]
        fn statuses_for_the_peer() {
            let status = |code: FailSafeErrorCode| DmError::from(FailSafeError::from(code)).code();

            for (code, expected) in [
                (
                    FailSafeErrorCode::FailSafeRequired,
                    ImStatusErrorCode::FailSafeRequired,
                ),
                (FailSafeErrorCode::Busy, ImStatusErrorCode::Busy),
                (
                    FailSafeErrorCode::InvalidAuthentication,
                    ImStatusErrorCode::Failure,
                ),
                (
                    FailSafeErrorCode::ArmedForOtherFabric,
                    ImStatusErrorCode::Failure,
                ),
                (
                    FailSafeErrorCode::OutOfSequence,
                    ImStatusErrorCode::ConstraintError,
                ),
                (FailSafeErrorCode::MissingCsr, ImStatusErrorCode::Failure),
                (
                    FailSafeErrorCode::InvalidRootCert,
                    ImStatusErrorCode::InvalidCommand,
                ),
                (FailSafeErrorCode::InvalidNoc, ImStatusErrorCode::Failure),
                (
                    FailSafeErrorCode::InvalidPublicKey,
                    ImStatusErrorCode::Failure,
                ),
                (
                    FailSafeErrorCode::FabricConflict,
                    ImStatusErrorCode::Failure,
                ),
                (
                    FailSafeErrorCode::InvalidAdminSubject,
                    ImStatusErrorCode::Failure,
                ),
                (FailSafeErrorCode::InvalidCert, ImStatusErrorCode::Failure),
                (FailSafeErrorCode::Crypto, ImStatusErrorCode::Failure),
            ] {
                assert_eq!(status(code), DmErrorCode::Status(expected));
            }

            // A fabric error has the same status with and without the fail-safe
            for code in FABRIC_ERROR_CODES {
                assert_eq!(status(FailSafeErrorCode::Fabric(code)), code.into());
            }
        }

        #[test]
        fn fabric_cert_and_crypto_errors_convert() {
            let code = |err: FailSafeError| err.code();

            assert_eq!(
                code(FabricError::from(FabricErrorCode::LabelConflict).into()),
                FailSafeErrorCode::Fabric(FabricErrorCode::LabelConflict)
            );
            assert_eq!(
                code(CertError::new(CertErrorCode::NotFound).into()),
                FailSafeErrorCode::InvalidCert
            );
            assert_eq!(
                code(CryptoError::new(CryptoErrorCode::NoMemory).into()),
                FailSafeErrorCode::Crypto
            );
        }
    }
}
