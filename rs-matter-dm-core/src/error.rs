/*
 *
 *    Copyright (c) 2026 Project CHIP Authors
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

//! The error of `rs-matter-dm-core`, and its bridges to the legacy `Error`.

use crate::im::ImStatusErrorCode;
use crate::tlv::{TlvError, TlvErrorCode};

// Only for the bridges to the legacy `Error` below
use crate::utils::error::{Error, ErrorCode};

rs_matter_utils::error_type!(
    /// The error of the cluster handlers.
    ///
    /// The Interaction Model turns each of these errors into a status in its
    /// reply to the peer, except `TlvNoSpace`. See [`DmErrorCode`].
    pub DmError, DmErrorCode
);

/// The errors of the cluster handlers.
///
/// A handler fails either because a TLV call failed, or with a status to send
/// to the peer. The Interaction Model picks the status for a TLV error by where
/// it happened, e.g. `CONSTRAINT_ERROR` when it decodes the value of a write.
/// `TlvNoSpace` is not reported at all: the Interaction Model splits the reply
/// into chunks instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DmErrorCode {
    // The TLV codes. They must come first, and in the same order as in
    // `TlvErrorCode`.
    //
    // This enum stays one byte only if Rust picks the values of these variants
    // (an explicit value would need `#[repr(u8)]`, which makes the enum two
    // bytes because of `Status`). Rust picks values that no `ImStatusErrorCode` has,
    // starting at 0x02, in the order of the variants. `TlvErrorCode` uses the
    // same values, in the same order. So each variant here has the same value
    // as its `TlvErrorCode`, and converting a `TlvError` into a `DmError` costs
    // nothing. The test `tlv_codes_keep_their_values` below checks this.
    //
    // See "Code values" in `docs/error-refactor-issue-192.md`.
    /// The TLV bytes are not well-formed.
    TlvMalformed,
    /// A TLV element is well-formed but not of the requested type.
    TlvTypeMismatch,
    /// A required TLV element or context tag is missing.
    TlvNotFound,
    /// A TLV element has the right type, but its value is not acceptable.
    TlvInvalidValue,
    /// The decoded TLV data did not fit in the destination.
    TlvCapacityExceeded,
    /// A TLV value is null where null is not allowed.
    TlvUnexpectedNull,
    /// The TLV writer ran out of room. The Interaction Model splits the reply
    /// into chunks; this is not reported to the peer.
    TlvNoSpace,
    /// A failure to report to the peer as this status.
    Status(ImStatusErrorCode),
    // Codes of `DmError`'s own, if it ever needs any, go here
}

impl From<TlvErrorCode> for DmErrorCode {
    fn from(code: TlvErrorCode) -> Self {
        match code {
            TlvErrorCode::Malformed => Self::TlvMalformed,
            TlvErrorCode::TypeMismatch => Self::TlvTypeMismatch,
            TlvErrorCode::NotFound => Self::TlvNotFound,
            TlvErrorCode::InvalidValue => Self::TlvInvalidValue,
            TlvErrorCode::CapacityExceeded => Self::TlvCapacityExceeded,
            TlvErrorCode::UnexpectedNull => Self::TlvUnexpectedNull,
            TlvErrorCode::NoSpace => Self::TlvNoSpace,
        }
    }
}

rs_matter_utils::error_from!(
    /// Each TLV code keeps its value, so this conversion compiles to nothing.
    ///
    /// With `alloc` and `backtrace`, the `TlvError` is kept as the source. With
    /// `error-location`, the place of the conversion is recorded.
    TlvError => DmError
);

// TODO: Remove the two bridges below once the cluster handlers in `rs-matter-dm`
// return `DmError`, and nothing else in `rs-matter-dm-core` returns the legacy
// `Error`.

/// For the code that still returns the legacy `Error`.
///
/// A TLV code becomes the legacy code that the same `TlvErrorCode` becomes. A
/// status becomes its legacy code, or `Failure` if it has none.
impl From<DmErrorCode> for ErrorCode {
    fn from(code: DmErrorCode) -> Self {
        match code {
            DmErrorCode::TlvMalformed => TlvErrorCode::Malformed.into(),
            DmErrorCode::TlvTypeMismatch => TlvErrorCode::TypeMismatch.into(),
            DmErrorCode::TlvNotFound => TlvErrorCode::NotFound.into(),
            DmErrorCode::TlvInvalidValue => TlvErrorCode::InvalidValue.into(),
            DmErrorCode::TlvCapacityExceeded => TlvErrorCode::CapacityExceeded.into(),
            DmErrorCode::TlvUnexpectedNull => TlvErrorCode::UnexpectedNull.into(),
            DmErrorCode::TlvNoSpace => TlvErrorCode::NoSpace.into(),
            DmErrorCode::Status(status) => status.to_error_code(),
        }
    }
}

// The legacy `Error` is not defined with `error_type!`, but it has a `convert`
// like the types that are, so `error_from!` works for it too.
rs_matter_utils::error_from!(
    /// For the cluster handlers that still return the legacy `Error`.
    ///
    /// The legacy `NoSpace` becomes `TlvNoSpace`, so that the Interaction Model
    /// still splits the reply into chunks. Every other legacy code becomes the
    /// status it is reported as today (`From<ErrorCode> for ImStatusErrorCode`).
    ///
    /// With `alloc` and `backtrace`, the legacy `Error` is kept as the source.
    /// With `error-location`, its places are kept, followed by the place of the
    /// conversion.
    Error => DmError, |err| {
        let code = match err.code() {
            ErrorCode::NoSpace => DmErrorCode::TlvNoSpace,
            code => DmErrorCode::Status(ImStatusErrorCode::from(code)),
        };

        err.convert(code).into()
    }
);

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    const TLV_CODES: [(TlvErrorCode, DmErrorCode); 7] = [
        (TlvErrorCode::Malformed, DmErrorCode::TlvMalformed),
        (TlvErrorCode::TypeMismatch, DmErrorCode::TlvTypeMismatch),
        (TlvErrorCode::NotFound, DmErrorCode::TlvNotFound),
        (TlvErrorCode::InvalidValue, DmErrorCode::TlvInvalidValue),
        (
            TlvErrorCode::CapacityExceeded,
            DmErrorCode::TlvCapacityExceeded,
        ),
        (TlvErrorCode::UnexpectedNull, DmErrorCode::TlvUnexpectedNull),
        (TlvErrorCode::NoSpace, DmErrorCode::TlvNoSpace),
    ];

    /// The byte that holds a code.
    fn byte(code: DmErrorCode) -> u8 {
        // SAFETY: `code_is_one_byte` checks that `DmErrorCode` is one byte, and
        // every byte of a valid value is initialized.
        unsafe { core::mem::transmute::<DmErrorCode, u8>(code) }
    }

    #[test]
    fn code_is_one_byte() {
        assert_eq!(core::mem::size_of::<DmErrorCode>(), 1);
    }

    /// See the comment on the TLV codes in `DmErrorCode`.
    #[test]
    fn tlv_codes_keep_their_values() {
        for (tlv_code, code) in TLV_CODES {
            assert_eq!(DmError::from(TlvError::new(tlv_code)).code(), code);
            assert_eq!(byte(code), tlv_code as u8, "{code:?}");
        }
    }

    #[test]
    fn statuses_keep_their_values() {
        for status in [
            ImStatusErrorCode::Failure,
            ImStatusErrorCode::InvalidCommand,
            ImStatusErrorCode::ConstraintError,
            ImStatusErrorCode::InvalidTransportType,
        ] {
            assert_eq!(byte(DmErrorCode::Status(status)), status as u8);
        }
    }

    #[test]
    fn bridge_to_legacy_error() {
        let legacy = |code: DmErrorCode| Error::from(DmError::new(code)).code();

        // A TLV code becomes what the same `TlvErrorCode` becomes
        for (tlv_code, code) in TLV_CODES {
            assert_eq!(legacy(code), ErrorCode::from(tlv_code));
        }

        assert_eq!(
            legacy(DmErrorCode::Status(ImStatusErrorCode::UnsupportedAttribute)),
            ErrorCode::AttributeNotFound
        );
        // A status without a legacy code of its own
        assert_eq!(
            legacy(DmErrorCode::Status(ImStatusErrorCode::Timeout)),
            ErrorCode::Failure
        );
    }

    #[test]
    fn bridge_from_legacy_error() {
        let from_legacy = |code: ErrorCode| DmError::from(Error::new(code)).code();

        // Still split into chunks
        assert_eq!(from_legacy(ErrorCode::NoSpace), DmErrorCode::TlvNoSpace);

        // Everything else is the status it is reported as today
        assert_eq!(
            from_legacy(ErrorCode::ConstraintError),
            DmErrorCode::Status(ImStatusErrorCode::ConstraintError)
        );
        assert_eq!(
            from_legacy(ErrorCode::AttributeNotFound),
            DmErrorCode::Status(ImStatusErrorCode::UnsupportedAttribute)
        );
        assert_eq!(
            from_legacy(ErrorCode::InvalidData),
            DmErrorCode::Status(ImStatusErrorCode::Failure)
        );
    }
}
