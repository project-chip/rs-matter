/*
 *
 *    Copyright (c) 2022-2026 Project CHIP Authors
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

//! The Interaction Model Encoding as defined by the Matter Core spec: the
//! wire-level TLV-serde types and path primitives - request/response payloads
//! (`ReadReq`, `ReportDataReq`, `WriteReq`, `InvReq`, …), paths (`AttrPath`,
//! `CmdPath`, `EventPath`, `GenericPath`), status codes and opcodes.
//!
//! This is the lowest layer of the Interaction Model: it is what the data model
//! depends upon, and what the IM engine and the IM client build their messages
//! from. The `ImClient` trait is how the generated cluster clients send
//! requests, without knowing the transport.

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(async_fn_in_trait)]
#![allow(unknown_lints)]
#![allow(clippy::uninlined_format_args)]
// `cargo llvm-cov` sets `coverage_nightly` when it runs on a nightly toolchain;
// the test modules are then excluded from the coverage report
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

use num::FromPrimitive;
use num_derive::FromPrimitive;

use crate::tlv::{FromTLV, TLVElement, TLVTag, TLVWrite, TlvError, TlvErrorCode, ToTLV, TLV};

// The dependencies, under the names the code uses for them
use rs_matter_tlv as tlv;
use rs_matter_utils as utils;

#[cfg(feature = "alloc")]
extern crate alloc;

// This mod MUST go first, so that the others see its macros.
pub(crate) mod fmt;

// Private: `rs-matter-im` glob-re-exports this crate, and a public `error`
// module would clash with its own `error` import. The error types are
// re-exported at the root instead.
mod error;

pub use attr::*;
pub use client::*;
pub use error::{ImError, ImErrorCode};
pub use event::*;
pub use invoke::*;
pub use invoke_builder::*;
pub use status::*;
pub use timed::*;
pub use types::*;

mod attr;
mod client;
mod event;
mod invoke;
mod invoke_builder;
mod status;
mod timed;
pub mod types;

/// Interaction Model ID as per the Matter Core spec
pub const PROTO_ID_INTERACTION_MODEL: u16 = 0x01;

/// `interactionModelRevision` value emitted on every outgoing IM message
/// rs-matter sends — both responder-side (ReportData / WriteResponse /
/// InvokeResponse / StatusResponse / SubscribeResponse, in [`crate::dm`]
/// and [`status`] / [`attr::subscribe`]) and requestor-side (the client
/// builders in [`crate::client`] and [`TimedReq`]).
///
/// The TLV context tag it is emitted under is [`IM_REVISION_TAG`] (= `0xFF`).
///
/// `13` has been the spec-mandated value since Matter 1.3; see the
/// "Revision History" of the Matter Core Specification.
pub const IM_REVISION: u8 = 13;

/// TLV context tag for the trailing `interactionModelRevision` field present on
/// every IM message (carries [`IM_REVISION`]). A Matter global element tag.
pub const IM_REVISION_TAG: u8 = 0xFF;

/// TLV context tag for the `fabricIndex` field of fabric-scoped structs.
/// A Matter global element tag.
pub const FABRIC_INDEX_TAG: u8 = 0xFE;

/// Every status of the Interaction Model except `Success`: the statuses that
/// say a request failed.
///
/// The value of each variant is its value on the wire.
#[derive(FromPrimitive, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum ImStatusErrorCode {
    Failure = 1,
    InvalidSubscription = 0x7D,
    UnsupportedAccess = 0x7E,
    UnsupportedEndpoint = 0x7F,
    InvalidAction = 0x80,
    UnsupportedCommand = 0x81,
    InvalidCommand = 0x85,
    UnsupportedAttribute = 0x86,
    ConstraintError = 0x87,
    UnsupportedWrite = 0x88,
    ResourceExhausted = 0x89,
    NotFound = 0x8b,
    UnreportableAttribute = 0x8c,
    InvalidDataType = 0x8d,
    UnsupportedRead = 0x8f,
    DataVersionMismatch = 0x92,
    Timeout = 0x94,
    UnsupportedNode = 0x9b,
    Busy = 0x9c,
    AccessRestricted = 0x9d,
    UnsupportedCluster = 0xc3,
    NoUpstreamSubscription = 0xc5,
    NeedsTimedInteraction = 0xc6,
    UnsupportedEvent = 0xc7,
    PathsExhausted = 0xc8,
    TimedRequestMisMatch = 0xc9,
    FailSafeRequired = 0xca,
    InvalidInState = 0xcb,
    NoCommandResponse = 0xcc,
    TermsAndConditionsChanged = 0xcd,
    MaintenanceRequired = 0xce,
    DynamicConstraintError = 0xcf,
    AlreadyExists = 0xd0,
    InvalidTransportType = 0xd1,
}

/// A status of the Interaction Model, as sent in a reply: `Success`, or the
/// failure in `Error`.
///
/// Unlike [`ImStatusErrorCode`], this enum has no `#[repr(u8)]`, as it would
/// make the enum two bytes. So the compiler picks the byte of `Success` in
/// memory, and it is not the wire value `0`. Use [`ImStatusCode::to_u8`] or
/// the TLV impls for the wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ImStatusCode {
    /// The request succeeded.
    Success,
    /// The request failed with this status.
    Error(ImStatusErrorCode),
}

// TODO: Remove these consts once every crate names its failures as
// `ImStatusErrorCode` (step 7b, commit 7 in `docs/error-refactor-issue-192.md`).
// Until then, they keep a use like `ImStatusCode::Busy` compiling.
#[allow(non_upper_case_globals)]
impl ImStatusCode {
    pub const Failure: Self = Self::Error(ImStatusErrorCode::Failure);
    pub const InvalidSubscription: Self = Self::Error(ImStatusErrorCode::InvalidSubscription);
    pub const UnsupportedAccess: Self = Self::Error(ImStatusErrorCode::UnsupportedAccess);
    pub const UnsupportedEndpoint: Self = Self::Error(ImStatusErrorCode::UnsupportedEndpoint);
    pub const InvalidAction: Self = Self::Error(ImStatusErrorCode::InvalidAction);
    pub const UnsupportedCommand: Self = Self::Error(ImStatusErrorCode::UnsupportedCommand);
    pub const InvalidCommand: Self = Self::Error(ImStatusErrorCode::InvalidCommand);
    pub const UnsupportedAttribute: Self = Self::Error(ImStatusErrorCode::UnsupportedAttribute);
    pub const ConstraintError: Self = Self::Error(ImStatusErrorCode::ConstraintError);
    pub const UnsupportedWrite: Self = Self::Error(ImStatusErrorCode::UnsupportedWrite);
    pub const ResourceExhausted: Self = Self::Error(ImStatusErrorCode::ResourceExhausted);
    pub const NotFound: Self = Self::Error(ImStatusErrorCode::NotFound);
    pub const UnreportableAttribute: Self = Self::Error(ImStatusErrorCode::UnreportableAttribute);
    pub const InvalidDataType: Self = Self::Error(ImStatusErrorCode::InvalidDataType);
    pub const UnsupportedRead: Self = Self::Error(ImStatusErrorCode::UnsupportedRead);
    pub const DataVersionMismatch: Self = Self::Error(ImStatusErrorCode::DataVersionMismatch);
    pub const Timeout: Self = Self::Error(ImStatusErrorCode::Timeout);
    pub const UnsupportedNode: Self = Self::Error(ImStatusErrorCode::UnsupportedNode);
    pub const Busy: Self = Self::Error(ImStatusErrorCode::Busy);
    pub const AccessRestricted: Self = Self::Error(ImStatusErrorCode::AccessRestricted);
    pub const UnsupportedCluster: Self = Self::Error(ImStatusErrorCode::UnsupportedCluster);
    pub const NoUpstreamSubscription: Self = Self::Error(ImStatusErrorCode::NoUpstreamSubscription);
    pub const NeedsTimedInteraction: Self = Self::Error(ImStatusErrorCode::NeedsTimedInteraction);
    pub const UnsupportedEvent: Self = Self::Error(ImStatusErrorCode::UnsupportedEvent);
    pub const PathsExhausted: Self = Self::Error(ImStatusErrorCode::PathsExhausted);
    pub const TimedRequestMisMatch: Self = Self::Error(ImStatusErrorCode::TimedRequestMisMatch);
    pub const FailSafeRequired: Self = Self::Error(ImStatusErrorCode::FailSafeRequired);
    pub const InvalidInState: Self = Self::Error(ImStatusErrorCode::InvalidInState);
    pub const NoCommandResponse: Self = Self::Error(ImStatusErrorCode::NoCommandResponse);
    pub const TermsAndConditionsChanged: Self =
        Self::Error(ImStatusErrorCode::TermsAndConditionsChanged);
    pub const MaintenanceRequired: Self = Self::Error(ImStatusErrorCode::MaintenanceRequired);
    pub const DynamicConstraintError: Self = Self::Error(ImStatusErrorCode::DynamicConstraintError);
    pub const AlreadyExists: Self = Self::Error(ImStatusErrorCode::AlreadyExists);
    pub const InvalidTransportType: Self = Self::Error(ImStatusErrorCode::InvalidTransportType);
}

impl ImStatusCode {
    /// The value of this status on the wire.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Error(e) => e as u8,
        }
    }

    /// The failure, or `None` for `Success`.
    #[inline]
    pub const fn error(self) -> Option<ImStatusErrorCode> {
        match self {
            Self::Success => None,
            Self::Error(e) => Some(e),
        }
    }

    /// `Ok(())` for `Success`, and `Err` with the failure otherwise.
    ///
    /// For code that wants `?` or the other methods of `Result`.
    #[inline]
    pub const fn result(self) -> Result<(), ImStatusErrorCode> {
        match self {
            Self::Success => Ok(()),
            Self::Error(e) => Err(e),
        }
    }
}

impl From<ImStatusErrorCode> for ImStatusCode {
    fn from(e: ImStatusErrorCode) -> Self {
        Self::Error(e)
    }
}

/// `Success` for `Ok(())`, and the failure for `Err`.
impl From<Result<(), ImStatusErrorCode>> for ImStatusCode {
    fn from(result: Result<(), ImStatusErrorCode>) -> Self {
        match result {
            Ok(()) => Self::Success,
            Err(e) => Self::Error(e),
        }
    }
}

/// Reads `0` as `Success`, and any other value as the `ImStatusErrorCode` with
/// that value.
impl FromTLV<'_> for ImStatusCode {
    fn from_tlv(t: &TLVElement) -> Result<Self, TlvError> {
        match t.u16()? {
            0 => Ok(Self::Success),
            v => FromPrimitive::from_u16(v)
                .map(Self::Error)
                .ok_or_else(|| TlvErrorCode::InvalidValue.into()),
        }
    }
}

impl ToTLV for ImStatusCode {
    fn to_tlv<W: TLVWrite>(&self, tag: &TLVTag, mut tw: W) -> Result<(), TlvError> {
        tw.u16(tag, self.to_u8() as _)
    }

    fn tlv_iter(&self, tag: TLVTag) -> impl Iterator<Item = Result<TLV<'_>, TlvError>> {
        TLV::u16(tag, self.to_u8() as _).into_tlv_iter()
    }
}

/// An enumeration of all possible opcodes used in the Interaction Model.
#[derive(FromPrimitive, Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum OpCode {
    Reserved = 0,
    StatusResponse = 1,
    ReadRequest = 2,
    SubscribeRequest = 3,
    SubscribeResponse = 4,
    ReportData = 5,
    WriteRequest = 6,
    WriteResponse = 7,
    InvokeRequest = 8,
    InvokeResponse = 9,
    TimedRequest = 10,
}

impl OpCode {
    /// Return `true` if the opcode payload is in TLV format.
    ///
    /// Currently, the payload of all IM opcodes except `Reserved` is in TLV format.
    pub const fn is_tlv(&self) -> bool {
        !matches!(self, Self::Reserved)
    }
}

/// A generic (possibly a wildcard) path with endpoint, clusters, and a leaf
///
/// The leaf could be a command, an attribute, or an event
///
/// Note that this type does not implement `FromTLV` / `ToTLV` because it does not correspond
/// to a specific TLV structure in the Interaction Model.
///
/// Note also that it only captures a _subset_ of the fields of `AttrPath`, and as such, it should be used with care!
///
/// Look at `AttrPath`, `CmdPath`, and `EventPath` for specific TLV structures, which
/// can be turned into `GenericPath` using their `to_gp()` method.
#[derive(Default, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct GenericPath {
    /// The endpoint ID, if specified, otherwise `None` for wildcard
    pub endpoint: Option<EndptId>,
    /// The cluster ID, if specified, otherwise `None` for wildcard
    pub cluster: Option<ClusterId>,
    /// The leaf ID, if specified, otherwise `None` for wildcard
    pub leaf: Option<u32>,
}

impl GenericPath {
    /// Create a new `GenericPath` with the given endpoint, cluster, and leaf.
    pub const fn new(
        endpoint: Option<EndptId>,
        cluster: Option<ClusterId>,
        leaf: Option<u32>,
    ) -> Self {
        Self {
            endpoint,
            cluster,
            leaf,
        }
    }

    /// Return the endpoint, cluster and leaf, if the path is not a wildcard
    pub fn not_wildcard(&self) -> Option<(EndptId, ClusterId, u32)> {
        match *self {
            GenericPath {
                endpoint: Some(e),
                cluster: Some(c),
                leaf: Some(l),
            } => Some((e, c, l)),
            _ => None,
        }
    }

    /// Return true, if the path is wildcard
    pub const fn is_wildcard(&self) -> bool {
        !matches!(
            *self,
            GenericPath {
                endpoint: Some(_),
                cluster: Some(_),
                leaf: Some(_),
            }
        )
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::tlv::{FromTLV, TLVElement, TLVTag, ToTLV};
    use crate::utils::storage::WriteBuf;

    use super::{GenericPath, ImStatusCode, ImStatusErrorCode, OpCode};

    #[test]
    fn status_result_round_trip() {
        assert_eq!(ImStatusCode::Success.result(), Ok(()));
        assert_eq!(
            ImStatusCode::Error(ImStatusErrorCode::Busy).result(),
            Err(ImStatusErrorCode::Busy)
        );
        assert_eq!(ImStatusCode::from(Ok(())), ImStatusCode::Success);
        assert_eq!(
            ImStatusCode::from(Err(ImStatusErrorCode::Busy)),
            ImStatusCode::Error(ImStatusErrorCode::Busy)
        );
    }

    #[test]
    fn generic_path_wildcard_helpers() {
        let concrete = GenericPath::new(Some(1), Some(6), Some(0));
        assert!(!concrete.is_wildcard());
        assert_eq!(concrete.not_wildcard(), Some((1, 6, 0)));

        for wildcard in [
            GenericPath::new(None, Some(6), Some(0)),
            GenericPath::new(Some(1), None, Some(0)),
            GenericPath::new(Some(1), Some(6), None),
            GenericPath::default(),
        ] {
            assert!(wildcard.is_wildcard());
            assert_eq!(wildcard.not_wildcard(), None);
        }
    }

    #[test]
    fn im_status_code_serde_and_opcode() {
        let mut buf = [0; 8];
        let mut wb = WriteBuf::new(&mut buf);

        ImStatusCode::Error(ImStatusErrorCode::UnsupportedCluster)
            .to_tlv(&TLVTag::Context(0), &mut wb)
            .unwrap();
        assert_eq!(wb.as_slice(), &[0x24, 0, 0xC3]);
        assert_eq!(
            ImStatusCode::from_tlv(&TLVElement::new(wb.as_slice())).unwrap(),
            ImStatusCode::Error(ImStatusErrorCode::UnsupportedCluster)
        );

        // Unknown numeric values are rejected
        assert!(ImStatusCode::from_tlv(&TLVElement::new(&[0x24, 0, 0x02])).is_err());

        assert!(OpCode::ReadRequest.is_tlv());
        assert!(!OpCode::Reserved.is_tlv());
    }
}
