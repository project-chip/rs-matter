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

//! The errors of `rs-matter-dm-core`, and their bridges to the legacy `Error`.

use crate::crypto::{CryptoError, CryptoErrorCode};
use crate::im::ImStatusErrorCode;
use crate::persist::PersistError;
use crate::tlv::{TlvError, TlvErrorCode};

// Only for the bridges to the legacy `Error` below
use crate::utils::error::{Error, ErrorCode};

rs_matter_utils::error_type!(
    /// The error of the cluster handlers.
    ///
    /// The Interaction Model turns each of these errors into a status in its
    /// reply to the peer, except `TlvNoSpace` and `NoTransaction`. See [`DmErrorCode`].
    pub DmError, DmErrorCode
);

/// The errors of the cluster handlers.
///
/// A handler fails either because a TLV call failed, or with a status to send
/// to the peer. The Interaction Model picks the status for a TLV error by where
/// it happened, e.g. `CONSTRAINT_ERROR` when it decodes the value of a write.
/// `TlvNoSpace` is not reported at all: the Interaction Model splits the reply
/// into chunks instead. Nor is `NoTransaction`: there is nobody to reply to.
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
    // The codes of `DmError`'s own. They must come last, so that the TLV codes
    // keep their values.
    /// The transaction that the operation is part of no longer exists, because
    /// its session was removed while the handler ran. There is nobody to reply to.
    NoTransaction,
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

impl From<ImStatusErrorCode> for DmErrorCode {
    fn from(status: ImStatusErrorCode) -> Self {
        Self::Status(status)
    }
}

/// So that a handler can fail with a status directly, e.g.
/// `Err(ImStatusErrorCode::ConstraintError.into())`.
impl From<ImStatusErrorCode> for DmError {
    rs_matter_utils::__error_track_caller! {
        fn from(status: ImStatusErrorCode) -> Self {
            Self::new(status.into())
        }
    }
}

impl From<CryptoErrorCode> for DmErrorCode {
    fn from(code: CryptoErrorCode) -> Self {
        Self::Status(match code {
            CryptoErrorCode::NoMemory => ImStatusErrorCode::ResourceExhausted,
            CryptoErrorCode::InvalidInput | CryptoErrorCode::BufferTooSmall => {
                ImStatusErrorCode::Failure
            }
        })
    }
}

// With `alloc` and `backtrace`, the `CryptoError` is kept as the source.
rs_matter_utils::error_from!(CryptoError => DmError);

rs_matter_utils::error_type!(
    /// The error of the background job of a handler, [`Handler::run`](crate::Handler::run).
    ///
    /// It ends the Interaction Model, and with it the node. The caller can only
    /// log it and, for example, restart. So it does not say what failed: the
    /// handler should log that before it returns the error.
    pub RunError, RunErrorCode
);

/// The code of a [`RunError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RunErrorCode {
    /// The job cannot go on.
    Failed,
}

// With `alloc` and `backtrace`, the error converted is kept as the source.
rs_matter_utils::error_from!(DmError => RunError, |err| err.convert(RunErrorCode::Failed).into());
rs_matter_utils::error_from!(PersistError => RunError, |err| err.convert(RunErrorCode::Failed).into());

rs_matter_utils::error_type!(
    /// The error of emitting an event.
    ///
    /// An event reports something that already happened, so failing to emit it is
    /// rarely a reason to fail the operation that it reports: log it and carry on.
    /// That is why this error does not convert into [`DmError`]. An operation which
    /// does need the event, e.g. because its response contains the event number,
    /// has to pick the status to fail with.
    pub EventError, EventErrorCode
);

/// The errors of emitting an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum EventErrorCode {
    /// The event does not fit even in an empty events queue. The queue is too
    /// small for the events of the node.
    TooLarge,
    /// The data of the event could not be written as TLV.
    Data,
}

// TODO: Remove this bridge together with the legacy `Error`
impl From<EventErrorCode> for ErrorCode {
    fn from(code: EventErrorCode) -> Self {
        match code {
            EventErrorCode::TooLarge => Self::ResourceExhausted,
            EventErrorCode::Data => Self::InvalidData,
        }
    }
}

// TODO: Remove the two bridges of `RunError` together with the legacy `Error`

impl From<RunErrorCode> for ErrorCode {
    fn from(code: RunErrorCode) -> Self {
        match code {
            RunErrorCode::Failed => Self::Failure,
        }
    }
}

rs_matter_utils::error_from!(Error => RunError, |err| err.convert(RunErrorCode::Failed).into());

// TODO: Remove the two bridges below once neither the code that calls the cluster
// handlers, nor the code that they call, uses the legacy `Error`.

/// For the callers of the cluster handlers, which still return the legacy `Error`.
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
            DmErrorCode::NoTransaction => ErrorCode::NoSession,
        }
    }
}

// The legacy `Error` is not defined with `error_type!`, but it has a `convert`
// like the types that are, so `error_from!` works for it too.
rs_matter_utils::error_from!(
    /// For the code that the cluster handlers call, and that still returns the
    /// legacy `Error`.
    ///
    /// The legacy `NoSpace` becomes `TlvNoSpace`, so that the Interaction Model
    /// still splits the reply into chunks. Every other legacy code becomes the
    /// status it is reported as today (`From<ErrorCode> for ImStatusErrorCode`).
    /// That includes `NoSession`, which may be about a session to another peer
    /// that the handler talks to, rather than about the transaction.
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

    /// The status is the one that the legacy `Error` of the same failure has.
    #[test]
    fn persist_and_crypto_errors_become_statuses() {
        use crate::persist::{PersistError, PersistErrorCode};

        for code in [
            PersistErrorCode::NoSpace,
            PersistErrorCode::BufferTooSmall,
            PersistErrorCode::Io,
            PersistErrorCode::InvalidValue,
        ] {
            assert_eq!(
                DmError::from(PersistError::new(code)).code(),
                DmError::from(Error::new(code.into())).code(),
            );
        }

        for code in [
            CryptoErrorCode::InvalidInput,
            CryptoErrorCode::NoMemory,
            CryptoErrorCode::BufferTooSmall,
        ] {
            assert_eq!(
                DmError::from(CryptoError::new(code)).code(),
                DmError::from(Error::new(code.into())).code(),
            );
        }
    }

    #[test]
    fn errors_fail_a_background_job() {
        use crate::persist::PersistErrorCode;

        for err in [
            RunError::from(DmError::from(ImStatusErrorCode::Busy)),
            RunError::from(PersistError::new(PersistErrorCode::Io)),
            RunError::from(Error::new(ErrorCode::NoNetworkInterface)),
        ] {
            assert_eq!(err.code(), RunErrorCode::Failed);
            assert_eq!(Error::from(err).code(), ErrorCode::Failure);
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
        assert_eq!(legacy(DmErrorCode::NoTransaction), ErrorCode::NoSession);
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
        // Not `NoTransaction`, as it may be about a session to another peer
        assert_eq!(
            from_legacy(ErrorCode::NoSession),
            DmErrorCode::Status(ImStatusErrorCode::Failure)
        );
    }
}
