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

//! The errors of `rs-matter-im-core`, and the bridge to the legacy `Error`.

use crate::tlv::{TlvError, TlvErrorCode};
use crate::{ImStatusCode, ImStatusErrorCode};

// Only for the bridge to the legacy `Error` below
use rs_matter_utils::error::ErrorCode;

rs_matter_utils::error_type!(
    /// The error of `rs-matter-im-core`.
    pub ImError, ImErrorCode
);

/// The errors raised when reading a peer's response to an Interaction Model
/// request.
///
/// A failure to read a request, or to build one, is a [`TlvError`]; this crate
/// raises nothing else on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ImErrorCode {
    /// The peer answered with this status.
    Status(ImStatusErrorCode),
    /// The response cannot be decoded, or lacks what was asked for.
    InvalidResponse,
}

impl ImError {
    /// The error for a status the peer answered with in place of data.
    ///
    /// A failure is `Status`. `Success` is not an error, so it is never a
    /// `Status`: answering with it in place of data leaves out the data, which
    /// is an `InvalidResponse`. Where `Success` is a valid answer, e.g. for a
    /// write, the caller handles it before calling this.
    pub(crate) fn for_status(status: ImStatusCode) -> Self {
        match status.error() {
            None => ImErrorCode::InvalidResponse.into(),
            Some(status) => ImErrorCode::Status(status).into(),
        }
    }
}

rs_matter_utils::error_from!(
    /// Every TLV error is an `InvalidResponse`: the only TLV errors that reach an
    /// `ImError` come from decoding a response, and no caller can act on why it could
    /// not be decoded. The TLV code is logged here, and with `alloc` and `backtrace`
    /// the `TlvError` is kept as the source.
    ///
    /// Do not use this for a TLV error raised while building a request: a `NoSpace`
    /// there means the request did not fit, not that the response was invalid.
    TlvError => ImError, |err| {
        match err.code() {
            TlvErrorCode::NoSpace => {
                // Only the TLV writer raises `NoSpace`, so this is a request-side
                // error that its caller should have handled
                warn!("TLV NoSpace converted to an ImError: a request-side error was not handled");
                debug_assert!(false, "TLV NoSpace converted to an ImError");
            }
            code => debug!("Invalid response: {:?}", code),
        }

        err.convert(ImErrorCode::InvalidResponse).into()
    }
);

rs_matter_utils::error_from!(
    /// A failure status the peer answered with becomes `Status`.
    ///
    /// With `error-location`, the place of the conversion is recorded. Pass
    /// a closure to `map_err`, e.g. `map_err(|status| status.into())`, not
    /// `map_err(ImError::from)`: through a function path, the place recorded
    /// is inside `map_err`.
    ImStatusErrorCode => ImError, |status| ImErrorCode::Status(status).into()
);

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `ImError`.
impl From<ImErrorCode> for ErrorCode {
    fn from(value: ImErrorCode) -> Self {
        match value {
            ImErrorCode::Status(status) => status.to_error_code(),
            ImErrorCode::InvalidResponse => ErrorCode::InvalidData,
        }
    }
}

/// The statuses that have a legacy `ErrorCode` of their own, for the conversions
/// in both directions.
///
/// One table rather than a `match` for each direction, to save flash: the values
/// of the statuses have gaps, so a `match` on them compiles to many comparisons.
const LEGACY_CODES: [(ImStatusErrorCode, ErrorCode); 21] = [
    (ImStatusErrorCode::UnsupportedNode, ErrorCode::NodeNotFound),
    (
        ImStatusErrorCode::UnsupportedEndpoint,
        ErrorCode::EndpointNotFound,
    ),
    (
        ImStatusErrorCode::UnsupportedCluster,
        ErrorCode::ClusterNotFound,
    ),
    (
        ImStatusErrorCode::UnsupportedAttribute,
        ErrorCode::AttributeNotFound,
    ),
    (
        ImStatusErrorCode::UnsupportedCommand,
        ErrorCode::CommandNotFound,
    ),
    (
        ImStatusErrorCode::UnsupportedEvent,
        ErrorCode::EventNotFound,
    ),
    (ImStatusErrorCode::InvalidAction, ErrorCode::InvalidAction),
    (ImStatusErrorCode::InvalidCommand, ErrorCode::InvalidCommand),
    (
        ImStatusErrorCode::InvalidDataType,
        ErrorCode::InvalidDataType,
    ),
    (
        ImStatusErrorCode::UnsupportedAccess,
        ErrorCode::UnsupportedAccess,
    ),
    (ImStatusErrorCode::Busy, ErrorCode::Busy),
    (
        ImStatusErrorCode::DataVersionMismatch,
        ErrorCode::DataVersionMismatch,
    ),
    (
        ImStatusErrorCode::ResourceExhausted,
        ErrorCode::ResourceExhausted,
    ),
    (
        ImStatusErrorCode::FailSafeRequired,
        ErrorCode::FailSafeRequired,
    ),
    (
        ImStatusErrorCode::NeedsTimedInteraction,
        ErrorCode::NeedsTimedInteraction,
    ),
    (
        ImStatusErrorCode::ConstraintError,
        ErrorCode::ConstraintError,
    ),
    (
        ImStatusErrorCode::DynamicConstraintError,
        ErrorCode::DynamicConstraintError,
    ),
    (ImStatusErrorCode::NotFound, ErrorCode::NotFound),
    (ImStatusErrorCode::AlreadyExists, ErrorCode::AlreadyExists),
    (
        ImStatusErrorCode::InvalidTransportType,
        ErrorCode::InvalidTransportType,
    ),
    (ImStatusErrorCode::InvalidInState, ErrorCode::InvalidInState),
];

/// A code that is not in `LEGACY_CODES` becomes `Failure`, except for two codes
/// that share the status of another code.
impl From<ErrorCode> for ImStatusErrorCode {
    // One copy, to save flash
    #[inline(never)]
    fn from(e: ErrorCode) -> Self {
        match e {
            ErrorCode::NoMemory => Self::ResourceExhausted,
            ErrorCode::TLVUnexpectedNull => Self::ConstraintError,
            _ => LEGACY_CODES
                .iter()
                .find(|(_, code)| *code == e)
                .map_or(Self::Failure, |(status, _)| *status),
        }
    }
}

impl ImStatusErrorCode {
    /// Convert a failure status to the legacy `ErrorCode`.
    ///
    /// A status without a legacy code of its own becomes `Failure`.
    // One copy, to save flash
    #[inline(never)]
    pub fn to_error_code(self) -> ErrorCode {
        LEGACY_CODES
            .iter()
            .find(|(status, _)| *status == self)
            .map_or(ErrorCode::Failure, |(_, code)| *code)
    }
}

impl ImStatusCode {
    /// Convert a status to the legacy `ErrorCode`.
    ///
    /// Returns `None` for `Success`, since success is not an error.
    pub fn to_error_code(self) -> Option<ErrorCode> {
        self.error().map(ImStatusErrorCode::to_error_code)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    use rs_matter_utils::error::Error;

    #[test]
    fn code_is_one_byte() {
        // `InvalidResponse` takes one of the values that `ImStatusCode` leaves unused
        assert_eq!(core::mem::size_of::<ImErrorCode>(), 1);
    }

    #[test]
    fn tlv_errors_are_invalid_responses() {
        for code in [
            TlvErrorCode::Malformed,
            TlvErrorCode::TypeMismatch,
            TlvErrorCode::NotFound,
            TlvErrorCode::InvalidValue,
            TlvErrorCode::CapacityExceeded,
            TlvErrorCode::UnexpectedNull,
        ] {
            assert_eq!(
                ImError::from(TlvError::new(code)).code(),
                ImErrorCode::InvalidResponse
            );
        }
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "TLV NoSpace converted to an ImError")]
    fn tlv_no_space_is_a_bug() {
        let _ = ImError::from(TlvError::new(TlvErrorCode::NoSpace));
    }

    #[test]
    fn statuses_in_place_of_data() {
        assert_eq!(
            ImError::for_status(ImStatusErrorCode::UnsupportedAttribute.into()).code(),
            ImErrorCode::Status(ImStatusErrorCode::UnsupportedAttribute)
        );
        // `Success` carries no data
        assert_eq!(
            ImError::for_status(ImStatusCode::Success).code(),
            ImErrorCode::InvalidResponse
        );
    }

    #[test]
    fn legacy_status_mapping() {
        // The error-code mapping is its own inverse for every status that
        // `From<ErrorCode>` produces. The bridges of the converted crates
        // rely on this: an error that goes from the legacy `Error` to a status
        // and back must keep its status.
        for code in [
            ImStatusErrorCode::Failure,
            ImStatusErrorCode::UnsupportedNode,
            ImStatusErrorCode::UnsupportedEndpoint,
            ImStatusErrorCode::UnsupportedCluster,
            ImStatusErrorCode::UnsupportedAttribute,
            ImStatusErrorCode::UnsupportedCommand,
            ImStatusErrorCode::UnsupportedEvent,
            ImStatusErrorCode::InvalidAction,
            ImStatusErrorCode::InvalidCommand,
            ImStatusErrorCode::InvalidDataType,
            ImStatusErrorCode::UnsupportedAccess,
            ImStatusErrorCode::Busy,
            ImStatusErrorCode::DataVersionMismatch,
            ImStatusErrorCode::ResourceExhausted,
            ImStatusErrorCode::FailSafeRequired,
            ImStatusErrorCode::NeedsTimedInteraction,
            ImStatusErrorCode::ConstraintError,
            ImStatusErrorCode::DynamicConstraintError,
            ImStatusErrorCode::NotFound,
            ImStatusErrorCode::AlreadyExists,
            ImStatusErrorCode::InvalidTransportType,
            ImStatusErrorCode::InvalidInState,
        ] {
            assert_eq!(ImStatusErrorCode::from(code.to_error_code()), code);
        }
        assert_eq!(ImStatusCode::Success.to_error_code(), None);
        assert_eq!(
            ImStatusErrorCode::Timeout.to_error_code(),
            ErrorCode::Failure
        );
        assert_eq!(
            ImStatusErrorCode::from(ErrorCode::NoSpace),
            ImStatusErrorCode::Failure
        );
        // The two codes that share the status of another code
        assert_eq!(
            ImStatusErrorCode::from(ErrorCode::NoMemory),
            ImStatusErrorCode::ResourceExhausted
        );
        assert_eq!(
            ImStatusErrorCode::from(ErrorCode::TLVUnexpectedNull),
            ImStatusErrorCode::ConstraintError
        );
    }

    #[test]
    fn bridge_to_legacy_error() {
        let legacy = |code: ImErrorCode| Error::from(ImError::new(code)).code();

        assert_eq!(
            legacy(ImErrorCode::Status(ImStatusErrorCode::UnsupportedAttribute)),
            ErrorCode::AttributeNotFound
        );
        assert_eq!(
            legacy(ImErrorCode::Status(ImStatusErrorCode::Busy)),
            ErrorCode::Busy
        );
        // A status without a legacy code of its own
        assert_eq!(
            legacy(ImErrorCode::Status(ImStatusErrorCode::Timeout)),
            ErrorCode::Failure
        );
        assert_eq!(legacy(ImErrorCode::InvalidResponse), ErrorCode::InvalidData);
    }
}
