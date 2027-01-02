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

//! Matter Commissioner support.
//!
//! Building blocks for the **commissioner** role — driving
//! a freshly-paired accessory through the standard commissioning
//! sequence and onto a fabric.
//!
//! # Scope and non-scope
//!
//! The types here orchestrate the *on-wire* commissioning flow only:
//! post-PASE invokes ([`Commissioner::commission`]) and post-AddNOC
//! CASE + `CommissioningComplete` ([`Commissioner::complete_via_case`]).
//!
//! Everything *off* the wire is the caller's responsibility:
//!
//!   - CA chain (RCAC, optional ICAC) generation — use [`cac::RcacGenerator`]
//!     / [`cac::IcacGenerator`]. In a real deployment the RCAC is
//!     minted once offline (typically on an HSM) and the ICAC at
//!     factory provisioning time. The commissioner only needs the ICAC
//!     private key + the RCAC and ICAC TLV certs at runtime.
//!   - Fabric install — i.e. `Fabrics::add` with the
//!     controller's NOC, the RCAC/ICAC chain and an IPK. The caller
//!     does this once before running any commissioning, then reuses
//!     the resulting `fab_idx` for every device.
//!   - NodeID allocation — devices get NodeIDs the caller picks (whatever
//!     scheme they prefer: counter, hash, configuration). Same for the
//!     NOC's ASN.1 serial number; the caller can simply pass
//!     `serial == node_id` if they have no other constraint.
//!   - Persistence — everything the caller wants to survive a restart
//!     (ICAC private key, `fab_idx`, NOC-serial / next-NodeID counters,
//!     the fabric itself) is theirs to write and read back.
//!
//! See `tests/commissioning.rs` and `examples/src/bin/commissioner_tests.rs`
//! for a fully-worked example wiring of all of the above against a
//! single in-process fabric.
//!
//! # Phase split
//!
//! [`Commissioner::commission`] (over PASE) and
//! [`Commissioner::complete_via_case`] (over CASE) are split because
//! the rs-matter device responder requires `CommissioningComplete` to
//! arrive over a CASE session (Matter Core spec — and
//! enforced by `Failsafe::disarm` which calls `get_case_fab_idx`).

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(async_fn_in_trait)]
#![allow(unknown_lints)]
#![allow(clippy::uninlined_format_args)]
// `cargo llvm-cov` sets `coverage_nightly` when it runs on a nightly toolchain;
// the test modules are then excluded from the coverage report
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

use core::future::{pending, Future};
use core::num::NonZeroU8;

use crate::cert::gen::Validity;
use crate::cert::CertError;
use crate::crypto::{Crypto, Rng, AEAD_CANON_KEY_LEN};
use crate::dm::NodeId;
use crate::dm::ROOT_ENDPOINT_ID;
use crate::im::{ImClientErrorCode, ImStatusErrorCode};
use crate::noc::NocGenerator;
use crate::sc::{ExchangeInitiator as _, ScErrorCode};
use crate::tlv::{FromTLV, OctetStr, TLVElement};
use crate::transport::exchange::Exchange;
use crate::transport::network::Address;
use crate::transport::session::SessionMode;
use crate::transport::{TransportErrorCode, TransportPreference};
use rs_matter_dm_clusters::general_commissioning::{
    CommissioningErrorEnum, GeneralCommissioningClient,
};
use rs_matter_dm_clusters::operational_credentials::{
    NodeOperationalCertStatusEnum, OperationalCredentialsClient,
};

// The dependencies, under the names the code uses for them
use rs_matter_cert as cert;
use rs_matter_crypto as crypto;
use rs_matter_dm_core as dm;
use rs_matter_node::Matter;
use rs_matter_node::{im, transport};
use rs_matter_sc as sc;
use rs_matter_tlv as tlv;
use rs_matter_utils::futures::{select, Either};
use rs_matter_utils::sync::blocking::CellMutex;
use rs_matter_utils::sync::MaybeSend;

#[cfg(feature = "alloc")]
extern crate alloc;

// This mod MUST go first, so that the others see its macros.
pub(crate) mod fmt;

pub mod cac;
mod error;
pub mod noc;

pub use error::{CommissionError, CommissionErrorCode};

/// NOCSRElements ([Matter Core spec]) is a struct with:
///   ctx(0) = `csr` (PKCS#10 CertificationRequest, DER-encoded)
///   ctx(1) = `CSRNonce` (32 bytes — must echo what we sent)
///   ctx(2..4) = vendor-reserved (ignored here)
const NOCSR_TAG_CSR: u8 = 1;
const NOCSR_TAG_NONCE: u8 = 2;

/// Knobs for [`Commissioner::commission`].
///
/// Per-device material (NodeID, validity) is passed as separate
/// arguments to [`Commissioner::commission`] — it's expected to vary
/// every call. This struct carries only the per-flow tunables.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CommissionOptions {
    /// `ExpiryLengthSeconds` for `ArmFailSafe`. The whole commissioning
    /// flow must complete before this expires, otherwise the device
    /// rolls back any partial state.
    pub fail_safe_secs: u16,
    /// Skip Device Attestation verification.
    ///
    /// Real DCL fetch + cert-chain validation is deferred to a follow-up.
    /// Until then the only supported mode is `true` (accept the device's
    /// attestation unconditionally) — suitable only for test devices like
    /// `chip-all-clusters-app`. Setting `false` causes commissioning to
    /// fail with [`CommissionErrorCode::Attestation`] (no verification path exists yet).
    pub allow_test_attestation: bool,
}

impl CommissionOptions {
    pub const fn new() -> Self {
        Self {
            fail_safe_secs: 60,
            allow_test_attestation: false,
        }
    }
}

impl Default for CommissionOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`Commissioner::commission`] returns on success.
///
/// Also the handoff between phase 1 (`commission`) and phase 2
/// ([`Commissioner::complete_via_case`]).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CommissionResult {
    /// Fabric slot the **device** assigned to us. Needed for subsequent
    /// `UpdateNOC` / `RemoveFabric` / `UpdateFabricLabel` invocations.
    /// (Independent of whatever local fabric index the **controller**
    /// recorded for the same fabric — see [`Commissioner::fab_idx`].)
    ///
    /// `NonZeroU8` because the Matter Core spec reserves `fabric_index=0`
    /// for "no fabric" / PASE — a successful `NOCResponse` carrying a
    /// device-side fabric slot is, by definition, non-zero.
    pub fabric_index: NonZeroU8,
    /// Echo of the NodeID the caller supplied to
    /// [`Commissioner::commission`] — kept here so the same struct can
    /// be threaded into [`Commissioner::complete_via_case`] without the
    /// caller having to plumb it separately.
    pub device_node_id: NodeId,
    /// The ID of the PASE session phase 1 ran over. The session stays open
    /// until [`Commissioner::complete_via_case`] is done; exchanges over it are
    /// opened with [`Exchange::initiate_for_session`].
    pub pase_session_id: u32,
}

/// A step of a commissioning, as [`CommissionHooks::step`] reports it.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CommissionStep {
    /// Establishing the PASE session ([`Commissioner::commission`] only).
    Pase,
    /// Arming the device's fail-safe.
    ArmFailSafe,
    /// Verifying the device's attestation.
    DeviceAttestation,
    /// Asking the device for a CSR, and signing its operational certificate.
    CsrRequest,
    /// Installing our root certificate on the device.
    AddTrustedRootCertificate,
    /// Installing the device's operational certificate.
    AddNoc,
    /// Finding the device on its operational network and establishing a CASE
    /// session with it. Reported again for each attempt.
    FindOperational,
    /// Telling the device that commissioning is complete. From here on, a
    /// cancel has no effect.
    CommissioningComplete,
    /// Rolling the device back after a cancel or a failure, by disarming its
    /// fail-safe.
    Cleanup,
}

/// What a caller of the [`Commissioner`] learns of a commissioning as it goes,
/// and how it cancels it. `()` reports nothing and never cancels.
pub trait CommissionHooks {
    /// Called as the commissioning starts `step`.
    fn step(&self, _step: CommissionStep) {}

    /// Resolves once the caller wants the commissioning cancelled, at once if
    /// it already does. It may be awaited several times in one commissioning.
    ///
    /// A cancel rolls the device back ([`CommissionStep::Cleanup`]), and the
    /// commissioning returns [`CommissionErrorCode::Cancelled`].
    fn cancelled(&self) -> impl Future<Output = ()> + MaybeSend {
        pending()
    }
}

impl<T> CommissionHooks for &T
where
    T: CommissionHooks,
{
    fn step(&self, step: CommissionStep) {
        T::step(self, step)
    }

    fn cancelled(&self) -> impl Future<Output = ()> + MaybeSend {
        T::cancelled(self)
    }
}

impl CommissionHooks for () {}

/// Stateful commissioner.
///
/// **The controller's fabric is expected to already be in
/// `matter.state.fabrics`** at the given `fab_idx` — the caller installs
/// it once via `Fabrics::add` before constructing any
/// commissioner. A single `Commissioner` instance can then be reused to
/// commission any number of devices onto that fabric.
///
/// It is built on rs-matter's public API only: [`Exchange`], the generated
/// cluster clients and the session table ([`Matter::with_state`]). An
/// application is therefore free to roll its own commissioning workflow, or to
/// add steps around this one.
pub struct Commissioner<'a, 'b, C: Crypto> {
    matter: &'a Matter<'a>,
    crypto: C,
    fab_idx: NonZeroU8,
    noc_generator: &'a mut NocGenerator<'b>,
    buf: &'a mut [u8],
    case_attempts: u8,
    transport: TransportPreference,
}

impl<'a, 'b, C: Crypto> Commissioner<'a, 'b, C> {
    /// Create a commissioner bound to a Matter stack, crypto backend,
    /// an already-installed fabric (`fab_idx`), an already-constructed
    /// NOC generator that signs against the chain stored on that
    /// fabric, and a scratch buffer.
    ///
    /// `buf` is used to copy the fabric's RCAC and (optionally) ICAC
    /// bytes out of the locked fabric table so they can be passed to
    /// the asynchronous `AddTrustedRootCertificate` / `AddNOC` invokes.
    /// It must be at least [`crate::cert::MAX_CERT_TLV_LEN`] bytes; the
    /// commissioner sequences the two transfers (RCAC first, then ICAC
    /// re-uses the same slot) so a single-cert worth of memory is
    /// enough.
    pub const fn new(
        matter: &'a Matter<'a>,
        crypto: C,
        fab_idx: NonZeroU8,
        noc_generator: &'a mut NocGenerator<'b>,
        buf: &'a mut [u8],
    ) -> Self {
        Self {
            matter,
            crypto,
            fab_idx,
            noc_generator,
            buf,
            case_attempts: Self::DEFAULT_CASE_ATTEMPTS,
            transport: TransportPreference::Mrp,
        }
    }

    /// How many times [`Self::complete_via_case`] drives the whole
    /// phase-2 sequence before giving up. See [`Self::with_case_attempts`].
    pub const DEFAULT_CASE_ATTEMPTS: u8 = 3;

    /// Override how many times phase 2 is attempted (default
    /// [`Self::DEFAULT_CASE_ATTEMPTS`]).
    ///
    /// Phase 2 runs immediately after the device has been told to join its
    /// operational network, so the first attempt regularly races the device: it
    /// may not have associated yet, or not yet be announcing over mDNS, and the
    /// resolve simply finds nothing. Retrying the whole sequence - discovery
    /// included - is what turns that race into a delay instead of a failure.
    ///
    /// This is deliberately scoped to commissioning. The CHIP SDK does the same:
    /// `FindOrEstablishSession` takes an `attemptCount` that defaults to 1, and
    /// the commissioner is the only caller that raises it (to 3).
    ///
    /// A value of 0 is treated as 1 (a single attempt).
    pub const fn with_case_attempts(mut self, attempts: u8) -> Self {
        self.case_attempts = attempts;
        self
    }

    /// Override the transport phase 2 establishes its CASE session over
    /// (default [`TransportPreference::Mrp`], i.e. UDP).
    ///
    /// Commissioning is a small-payload exchange, so UDP is the right default and
    /// what the CHIP SDK's commissioner always uses. The knob exists for devices
    /// that run no UDP transport at all - rs-matter permits a TCP-only node, and
    /// such a device cannot be finalised over UDP.
    pub const fn with_transport(mut self, transport: TransportPreference) -> Self {
        self.transport = transport;
        self
    }

    /// Index of the controller's fabric in `matter.state.fabrics`. The
    /// caller picked this when installing the fabric; the commissioner
    /// simply propagates it (e.g. into [`CommissionResult`] callers
    /// build on top).
    pub const fn fab_idx(&self) -> NonZeroU8 {
        self.fab_idx
    }

    /// Phase 1 — establish a new PASE session to the device at `peer_addr` with
    /// `passcode`, then drive `ArmFailSafe` through `AddNOC` over it.
    ///
    /// See [`Self::commission_over_pase`].
    pub async fn commission<H: CommissionHooks>(
        &mut self,
        peer_addr: Address,
        passcode: u32,
        opts: &CommissionOptions,
        device_node_id: NodeId,
        validity: Validity,
        hooks: H,
    ) -> Result<CommissionResult, CommissionError> {
        hooks.step(CommissionStep::Pase);

        let pase_session_id = cancellable(
            Exchange::establish_pase(self.matter, &self.crypto, peer_addr, passcode),
            &hooks,
        )
        .await
        .inspect_err(|err| log_failure(CommissionStep::Pase, err))?;

        self.commission_over_pase(pase_session_id, opts, device_node_id, validity, hooks)
            .await
    }

    /// Phase 1 — drive `ArmFailSafe` through `AddNOC` over the PASE session
    /// `pase_session_id`, e.g. one the caller established with
    /// `Exchange::establish_pase` to read the device first: while the device
    /// holds it, it accepts no other.
    ///
    /// On success the session stays open for the steps the caller runs over it
    /// before phase 2 (e.g. network commissioning), and phase 2 expires it when
    /// done; a caller not going on to phase 2 ends it with [`Self::end_pase`].
    /// On failure it is expired on return.
    ///
    /// `hooks` follows the steps, and can cancel the commissioning: the device is
    /// then rolled back too.
    ///
    /// `device_node_id` is the NodeID the caller wishes to assign to
    /// the device on the controller's fabric. `validity` is the NOC's
    /// validity window — typically [`crate::cert::gen::VALID_FOREVER`]
    /// for long-lived deployments, or a bounded window for short-lived
    /// re-issuance. The NOC's ASN.1 serial number is derived from the
    /// NodeID (see [`NocGenerator::generate`]).
    ///
    /// On success the device has accepted our RCAC + NOC and assigned
    /// us a [`CommissionResult::fabric_index`], but its fail-safe is
    /// still armed. Phase 2
    /// ([`Self::complete_via_case`]) finalises commissioning over
    /// CASE; if the caller doesn't run it before the fail-safe expires
    /// the device rolls back.
    pub async fn commission_over_pase<H: CommissionHooks>(
        &mut self,
        pase_session_id: u32,
        opts: &CommissionOptions,
        device_node_id: NodeId,
        validity: Validity,
        hooks: H,
    ) -> Result<CommissionResult, CommissionError> {
        // A CASE session to the NodeID we are about to assign can only be left
        // over from a previous holder of it (NodeIDs get reused, e.g. after a
        // decommission): no live device can hold an ID we are only now handing
        // out. Left in place, phase 2 would resume it and lose an attempt finding
        // out it is dead - fatal when it is given a single one.
        let fab_idx = self.fab_idx;
        self.matter.with_state(|state| {
            state.sessions.remove_case_for_peer(fab_idx, device_node_id);
        });

        // Notify that a session was removed
        self.matter.transport().notify_session_removed();

        let hooks = StepTracker::new(hooks, CommissionStep::ArmFailSafe);

        let result = cancellable(
            self.add_to_fabric(pase_session_id, opts, device_node_id, validity, &hooks),
            &hooks,
        )
        .await;

        if let Err(err) = &result {
            hooks.log_failure(err);

            // Roll the device back at once, as CHIP does, so it can be
            // commissioned again right away: some steps can only be taken once
            // per armed fail-safe. Best-effort, as the device may be gone.
            hooks.step(CommissionStep::Cleanup);
            let _ = self.disarm_fail_safe(pase_session_id).await;
            self.end_pase(pase_session_id);
        }

        result
    }

    /// Disarm the device's fail-safe (`ArmFailSafe` with a zero expiry) over the
    /// PASE session `pase_session_id` that [`Self::commission`] left open, so
    /// the device rolls the commissioning back at once: for a caller cancelling,
    /// or giving up before phase 2. Does not end the session (see
    /// [`Self::end_pase`]).
    pub async fn disarm_fail_safe(&self, pase_session_id: u32) -> Result<(), CommissionError> {
        self.arm_fail_safe(pase_session_id, 0).await
    }

    /// Expire the PASE session `pase_session_id`, for a caller not going on to
    /// phase 2 after [`Self::commission`]. Expired rather than removed, so the
    /// last step's trailing ack still goes out. The device drops the session
    /// once commissioned, and after a failure it may have lost it already (e.g.
    /// it rebooted). Does nothing if `pase_session_id` is not a PASE session.
    pub fn end_pase(&self, pase_session_id: u32) {
        self.matter.with_state(|state| {
            state.sessions.expire_where(|sess| {
                sess.id() == pase_session_id
                    && matches!(sess.get_session_mode(), SessionMode::Pase { .. })
                    && !sess.is_expired()
            });
        });
    }

    /// Phase 2 — establish CASE against the device's freshly-installed
    /// operational identity and invoke `CommissioningComplete` over it.
    ///
    /// The device's operational endpoint is discovered via `_matter._tcp` mDNS
    /// from `(fabric, device_node_id)`.
    ///
    /// The sequence is attempted up to [`Self::with_case_attempts`] times: it
    /// runs immediately after the device was told to join its network, so losing
    /// the first race against the device coming online is routine.
    ///
    /// `hooks` follows the steps, and can cancel the commissioning until
    /// [`CommissionStep::CommissioningComplete`]: the device is then rolled back.
    /// After a failure, as in CHIP, its fail-safe is left to expire instead.
    pub async fn complete_via_case<H: CommissionHooks>(
        &mut self,
        phase1: &CommissionResult,
        hooks: H,
    ) -> Result<(), CommissionError> {
        let hooks = StepTracker::new(hooks, CommissionStep::FindOperational);

        let result = self.try_complete_via_case(phase1, &hooks).await;

        if let Err(err) = &result {
            hooks.log_failure(err);

            if err.code() == CommissionErrorCode::Cancelled {
                hooks.step(CommissionStep::Cleanup);
                let _ = self.disarm_fail_safe(phase1.pase_session_id).await;
            }
        }

        // As CHIP does, the PASE session lasts until commissioning is over.
        self.end_pase(phase1.pase_session_id);

        result
    }

    /// [`Self::complete_via_case`], short of ending the PASE session.
    async fn try_complete_via_case<H: CommissionHooks>(
        &mut self,
        phase1: &CommissionResult,
        hooks: H,
    ) -> Result<(), CommissionError> {
        let fab_idx = self.fab_idx;

        let mut attempt = 1;

        loop {
            match self
                .commissioning_complete(fab_idx, phase1.device_node_id, &hooks)
                .await
            {
                Err(err) if attempt < self.case_attempts && phase2_worth_retrying(&err) => {
                    warn!(
                        "Commissioning phase 2 attempt {} failed: {:?}; retrying",
                        attempt, err
                    );

                    attempt += 1;
                }
                result => break result,
            }
        }
    }

    /// Phase 1 of [`Self::commission_over_pase`].
    async fn add_to_fabric<H: CommissionHooks>(
        &mut self,
        pase_session_id: u32,
        opts: &CommissionOptions,
        device_node_id: NodeId,
        validity: Validity,
        hooks: H,
    ) -> Result<CommissionResult, CommissionError> {
        hooks.step(CommissionStep::ArmFailSafe);
        self.arm_fail_safe(pase_session_id, opts.fail_safe_secs)
            .await?;

        // Device Attestation — structural hook. See [`CommissionOptions::allow_test_attestation`].
        hooks.step(CommissionStep::DeviceAttestation);
        self.verify_device_attestation(opts).await?;

        // CSRRequest: random 32B nonce, then validate the device's echo
        // and mint the operational NOC in the same scope where the CSR
        // is borrowed from the response RX buffer — no per-call staging
        // copy of the (up to ~400-byte) DER blob on our stack.
        let mut csr_nonce = [0u8; 32];
        self.crypto
            .rand()
            .map_err(|err| err.convert(CommissionErrorCode::Crypto))?
            .fill_bytes(&mut csr_nonce);

        // Field-projection borrows so the closure passed to
        // `csr_request` (and the buf-staged AddTrustedRoot / AddNOC
        // calls below) don't conflict with a `&self` borrow.
        let matter = self.matter;
        let crypto = &self.crypto;
        let fab_idx = self.fab_idx;
        let noc_generator = &mut *self.noc_generator;
        let buf = &mut *self.buf;

        // Sign the device NOC. The returned slice lives in
        // `noc_generator.buf` — independent of `buf`, so we can use
        // both side-by-side below.
        hooks.step(CommissionStep::CsrRequest);
        let noc = Self::csr_request(matter, crypto, pase_session_id, &csr_nonce, |csr_der| {
            noc_generator.generate(crypto, csr_der, device_node_id, &[], validity)
        })
        .await?;

        // Stage the RCAC in `buf`, send `AddTrustedRootCertificate`,
        // then re-use the same slot for the ICAC + grab IPK and admin
        // scalars on the way. Two `with_state` passes (cheap — mutex
        // + table lookup) keep the staging buffer to a single
        // `MAX_CERT_TLV_LEN` slot. IPK is a 16-byte fixed-size stack
        // array — trivial.
        let rcac_len = matter.with_state(|state| {
            let fabric = state
                .fabrics
                .get(fab_idx)
                .ok_or(CommissionErrorCode::NoFabric)?;
            let rcac = fabric.root_ca();
            if rcac.len() > buf.len() {
                return Err(CommissionErrorCode::BufferTooSmall.into());
            }
            buf[..rcac.len()].copy_from_slice(rcac);
            Ok::<_, CommissionError>(rcac.len())
        })?;
        hooks.step(CommissionStep::AddTrustedRootCertificate);
        Self::add_trusted_root_certificate(matter, crypto, pase_session_id, &buf[..rcac_len])
            .await?;

        // IPK as sent on the wire is the **epoch key** (the raw
        // 16-byte input to the group-key derivation), not the
        // per-fabric derived `op_key`. `KeySet` stores both;
        // `.epoch_key()` is the right one.
        let mut ipk_bytes = [0u8; AEAD_CANON_KEY_LEN];
        let (icac_len, admin_node_id, admin_vendor_id) = matter.with_state(|state| {
            let fabric = state
                .fabrics
                .get(fab_idx)
                .ok_or(CommissionErrorCode::NoFabric)?;
            let icac = fabric.icac();
            if icac.len() > buf.len() {
                return Err(CommissionErrorCode::BufferTooSmall.into());
            }
            buf[..icac.len()].copy_from_slice(icac);
            ipk_bytes.copy_from_slice(fabric.ipks().dest_id_keyset().epoch_key().access());
            Ok::<_, CommissionError>((icac.len(), fabric.node_id(), fabric.vendor_id()))
        })?;

        // AddNOC. `&buf[..icac_len]` is empty for RCAC-direct fabrics
        // (the codegen builder skips the field entirely); non-empty ⇒
        // the full `[RCAC, ICAC, NOC]` chain is shipped.
        hooks.step(CommissionStep::AddNoc);
        let fabric_index = Self::add_noc(
            matter,
            crypto,
            pase_session_id,
            noc,
            &buf[..icac_len],
            &ipk_bytes,
            admin_node_id,
            admin_vendor_id,
        )
        .await?;

        Ok(CommissionResult {
            fabric_index,
            device_node_id,
            pase_session_id,
        })
    }

    /// `GeneralCommissioning::ArmFailSafe(expiry, breadcrumb=0)`.
    pub(crate) async fn arm_fail_safe(
        &self,
        pase_session_id: u32,
        expiry_seconds: u16,
    ) -> Result<(), CommissionError> {
        let exchange =
            Exchange::initiate_for_session(self.matter.transport(), &self.crypto, pase_session_id)?;

        Self::send_arm_fail_safe(exchange, expiry_seconds).await
    }

    /// `GeneralCommissioning::ArmFailSafe(expiry, breadcrumb=0)` on `exchange`.
    async fn send_arm_fail_safe(
        exchange: Exchange<'_>,
        expiry_seconds: u16,
    ) -> Result<(), CommissionError> {
        let handle = exchange
            .general_commissioning()
            .arm_fail_safe(ROOT_ENDPOINT_ID, |req| {
                req.expiry_length_seconds(expiry_seconds)?
                    .breadcrumb(0)?
                    .end()
            })
            .await?;

        let code = handle.response()?.error_code()?;

        handle.complete().await?;

        if code != CommissioningErrorEnum::OK {
            return Err(CommissionErrorCode::Refused(code).into());
        }

        Ok(())
    }

    /// `OperationalCredentials::CSRRequest(nonce)` — hands the
    /// DER-encoded PKCS#10 CSR pulled out of the NOCSRElements payload
    /// to `use_csr` (with the nonce echo already validated).
    ///
    /// The CSR slice handed to the closure is borrowed *directly* from
    /// the response RX buffer — no per-call staging copy. The buffer
    /// stays alive for the duration of `use_csr`; the trailing
    /// `StatusResponse(Success)` ACK is sent after it returns.
    ///
    /// Static-style (no `&self` receiver) so the caller can pass a
    /// closure that re-borrows other `Commissioner` fields (e.g.
    /// `noc_generator`, `crypto`) without conflicting with a `&self`
    /// borrow on this method.
    pub(crate) async fn csr_request<'m, F, R>(
        matter: &'m Matter<'m>,
        crypto: &C,
        pase_session_id: u32,
        csr_nonce: &[u8; 32],
        use_csr: F,
    ) -> Result<R, CommissionError>
    where
        F: FnOnce(&[u8]) -> Result<R, CertError>,
    {
        let exchange = Exchange::initiate_for_session(matter.transport(), crypto, pase_session_id)?;

        let handle = exchange
            .operational_credentials()
            .csr_request(ROOT_ENDPOINT_ID, |req| {
                req.csr_nonce(OctetStr::new(csr_nonce))?
                    .is_for_update_noc(None)?
                    .end()
            })
            .await?;

        let result = {
            let resp = handle.response()?;
            let nocsr_bytes = resp.nocsr_elements()?;

            // NOCSRElements is itself TLV — its `csr` and `CSRNonce`
            // fields live at ctx(1) and ctx(2) of an anonymous struct.
            let root = TLVElement::new(nocsr_bytes.0).structure()?;
            let csr_tlv = OctetStr::from_tlv(&root.ctx(NOCSR_TAG_CSR)?)?;
            let nonce_echo = OctetStr::from_tlv(&root.ctx(NOCSR_TAG_NONCE)?)?;

            if nonce_echo.0 != csr_nonce {
                // Replay / freshness failure — abort before minting a NOC.
                warn!("The CSR of the device does not have our nonce");

                return Err(
                    CommissionErrorCode::Request(ImClientErrorCode::InvalidResponse).into(),
                );
            }

            use_csr(csr_tlv.0)?
        };

        handle.complete().await?;

        Ok(result)
    }

    /// `OperationalCredentials::AddTrustedRootCertificate(rcac_tlv)`.
    ///
    /// Static-style for the same reason as [`Self::csr_request`] — the
    /// caller in [`Self::commission`] is holding a `&mut self.noc_generator`
    /// projection borrow when it invokes this.
    pub(crate) async fn add_trusted_root_certificate<'m>(
        matter: &'m Matter<'m>,
        crypto: &C,
        pase_session_id: u32,
        rcac_tlv: &[u8],
    ) -> Result<(), CommissionError> {
        let exchange = Exchange::initiate_for_session(matter.transport(), crypto, pase_session_id)?;

        exchange
            .operational_credentials()
            .add_trusted_root_certificate(ROOT_ENDPOINT_ID, |req| {
                req.root_ca_certificate(OctetStr::new(rcac_tlv))?.end()
            })
            .await?;

        Ok(())
    }

    /// `OperationalCredentials::AddNOC(noc, icac?, ipk, admin_subject,
    /// admin_vendor_id)` — returns the FabricIndex the device assigned.
    ///
    /// Pass an empty `icac` slice when the controller signs NOCs
    /// directly off the RCAC (no ICAC tier).
    ///
    /// Static-style: see [`Self::add_trusted_root_certificate`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn add_noc<'m>(
        matter: &'m Matter<'m>,
        crypto: &C,
        pase_session_id: u32,
        noc: &[u8],
        icac: &[u8],
        ipk: &[u8],
        admin_case_subject: u64,
        admin_vendor_id: u16,
    ) -> Result<NonZeroU8, CommissionError> {
        let exchange = Exchange::initiate_for_session(matter.transport(), crypto, pase_session_id)?;

        let handle = exchange
            .operational_credentials()
            .add_noc(ROOT_ENDPOINT_ID, |req| {
                req.noc_value(OctetStr::new(noc))?
                    .icac_value(if icac.is_empty() {
                        None
                    } else {
                        Some(OctetStr::new(icac))
                    })?
                    .ipk_value(OctetStr::new(ipk))?
                    .case_admin_subject(admin_case_subject)?
                    .admin_vendor_id(admin_vendor_id)?
                    .end()
            })
            .await?;

        let (status, fabric_index) = {
            let resp = handle.response()?;
            (resp.status_code()?, resp.fabric_index()?)
        };

        handle.complete().await?;

        if status != NodeOperationalCertStatusEnum::OK {
            return Err(CommissionErrorCode::NocRefused(status).into());
        }

        // Spec reserves `fabric_index=0` for PASE / no-fabric; the
        // device must assign a non-zero slot on a successful `AddNOC`.
        // A missing field or a zero value is a peer-side bug — surface
        // it as `InvalidResponse` rather than silently widening.
        fabric_index
            .and_then(NonZeroU8::new)
            .ok_or_else(|| CommissionErrorCode::Request(ImClientErrorCode::InvalidResponse).into())
    }

    pub(crate) async fn commissioning_complete<H: CommissionHooks>(
        &self,
        fab_idx: NonZeroU8,
        peer_node_id: NodeId,
        hooks: H,
    ) -> Result<(), CommissionError> {
        hooks.step(CommissionStep::FindOperational);

        let exchange = cancellable(
            Exchange::initiate_with_transport(
                self.matter,
                &self.crypto,
                fab_idx,
                peer_node_id,
                self.transport,
            ),
            &hooks,
        )
        .await?;

        // Not cancellable any more: the device may commit the commissioning as
        // soon as it gets the request.
        hooks.step(CommissionStep::CommissioningComplete);

        let handle = exchange
            .general_commissioning()
            .commissioning_complete(ROOT_ENDPOINT_ID)
            .await?;

        let code = handle.response()?.error_code()?;

        handle.complete().await?;

        if code != CommissioningErrorEnum::OK {
            return Err(CommissionErrorCode::Refused(code).into());
        }

        Ok(())
    }

    /// DAC verification placeholder.
    ///
    /// Returns `Ok(())` iff `allow_test_attestation` is set; real
    /// verification (RequestAttestation → DCL chain validation) lands
    /// in a follow-up.
    async fn verify_device_attestation(
        &self,
        opts: &CommissionOptions,
    ) -> Result<(), CommissionError> {
        if opts.allow_test_attestation {
            return Ok(());
        }

        Err(CommissionErrorCode::Attestation.into())
    }
}

/// Whether a failed phase-2 attempt is worth driving the whole sequence again: the device
/// is not there yet, or it is busy.
fn phase2_worth_retrying(err: &CommissionError) -> bool {
    err.is_peer_unresponsive()
        || matches!(
            err.code(),
            CommissionErrorCode::Session(
                ScErrorCode::Transport(
                    TransportErrorCode::NotFound | TransportErrorCode::NoSession
                ) | ScErrorCode::StatusBusy
            ) | CommissionErrorCode::Request(
                ImClientErrorCode::TransportNoSession
                    | ImClientErrorCode::Status(ImStatusErrorCode::Busy)
            )
        )
}

/// `fut`, unless `hooks` cancels it first.
async fn cancellable<T, E, F, H>(fut: F, hooks: H) -> Result<T, CommissionError>
where
    E: Into<CommissionError>,
    F: Future<Output = Result<T, E>>,
    H: CommissionHooks,
{
    match select(fut, hooks.cancelled()).await {
        Either::First(result) => result.map_err(Into::into),
        Either::Second(()) => Err(CommissionErrorCode::Cancelled.into()),
    }
}

/// Log a commissioning that failed at `step`. A cancel is not a failure.
fn log_failure(step: CommissionStep, err: &CommissionError) {
    if err.code() != CommissionErrorCode::Cancelled {
        warn!("Commissioning failed at step {:?}: {:?}", step, err);
    }
}

/// [`CommissionHooks`] that also remember the last step, so that a failure can
/// name it.
struct StepTracker<H> {
    hooks: H,
    step: CellMutex<CommissionStep>,
}

impl<H> StepTracker<H> {
    /// `step` is the first step, until another is reported.
    const fn new(hooks: H, step: CommissionStep) -> Self {
        Self {
            hooks,
            step: CellMutex::new(step),
        }
    }

    /// Log a failure of the commissioning at the last step.
    fn log_failure(&self, err: &CommissionError) {
        log_failure(self.step.lock(|step| *step), err);
    }
}

impl<H> CommissionHooks for StepTracker<H>
where
    H: CommissionHooks,
{
    fn step(&self, step: CommissionStep) {
        self.step.lock(|last| *last = step);
        self.hooks.step(step);
    }

    fn cancelled(&self) -> impl Future<Output = ()> + MaybeSend {
        self.hooks.cancelled()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn phase2_retried_if_the_device_may_answer_later() {
        use CommissionErrorCode::*;

        for (code, expected) in [
            (
                Session(ScErrorCode::Transport(TransportErrorCode::NotFound)),
                true,
            ),
            (
                Session(ScErrorCode::Transport(TransportErrorCode::NoSession)),
                true,
            ),
            (
                Session(ScErrorCode::Transport(TransportErrorCode::TxTimeout)),
                true,
            ),
            (
                Session(ScErrorCode::Transport(TransportErrorCode::Crypto)),
                false,
            ),
            (Session(ScErrorCode::StatusBusy), true),
            (Session(ScErrorCode::NotAuthenticated), false),
            (Request(ImClientErrorCode::TransportRxTimeout), true),
            (Request(ImClientErrorCode::TransportNoSession), true),
            (
                Request(ImClientErrorCode::Status(ImStatusErrorCode::Busy)),
                true,
            ),
            (
                Request(ImClientErrorCode::Status(ImStatusErrorCode::NotFound)),
                false,
            ),
            (Request(ImClientErrorCode::InvalidResponse), false),
            (Refused(CommissioningErrorEnum::NoFailSafe), false),
            (Cancelled, false),
        ] {
            assert_eq!(phase2_worth_retrying(&code.into()), expected, "{code:?}");
        }
    }
}
