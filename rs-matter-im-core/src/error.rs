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

//! The errors of `rs-matter-im-core`, and the bridge to the legacy `Error`.

use crate::tlv::{TlvError, TlvErrorCode};
use crate::IMStatusCode;

// Only for the bridge to the legacy `Error` below
use rs_matter_utils::error::ErrorCode;

// TODO: Re-exported for the build closures of `ImClient` (`client.rs`), which return
// it until the builders that `codegen` generates for the cluster structs return
// `TlvError`. Make it private then, like `ErrorCode`.
pub(crate) use rs_matter_utils::error::Error;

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
    /// The peer answered with this status. Never `Success`, which is not an error.
    Status(IMStatusCode),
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
    pub(crate) fn for_status(status: IMStatusCode) -> Self {
        match status {
            IMStatusCode::Success => ImErrorCode::InvalidResponse.into(),
            status => ImErrorCode::Status(status).into(),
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

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `ImError`.
impl From<ImErrorCode> for ErrorCode {
    fn from(value: ImErrorCode) -> Self {
        match value {
            ImErrorCode::Status(status) => status.to_error_code().unwrap_or(ErrorCode::Failure),
            ImErrorCode::InvalidResponse => ErrorCode::InvalidData,
        }
    }
}

impl From<ErrorCode> for IMStatusCode {
    fn from(e: ErrorCode) -> Self {
        match e {
            ErrorCode::NodeNotFound => IMStatusCode::UnsupportedNode,
            ErrorCode::EndpointNotFound => IMStatusCode::UnsupportedEndpoint,
            ErrorCode::ClusterNotFound => IMStatusCode::UnsupportedCluster,
            ErrorCode::AttributeNotFound => IMStatusCode::UnsupportedAttribute,
            ErrorCode::CommandNotFound => IMStatusCode::UnsupportedCommand,
            ErrorCode::EventNotFound => IMStatusCode::UnsupportedEvent,
            ErrorCode::InvalidAction => IMStatusCode::InvalidAction,
            ErrorCode::InvalidCommand => IMStatusCode::InvalidCommand,
            ErrorCode::InvalidDataType => IMStatusCode::InvalidDataType,
            ErrorCode::UnsupportedAccess => IMStatusCode::UnsupportedAccess,
            ErrorCode::Busy => IMStatusCode::Busy,
            ErrorCode::DataVersionMismatch => IMStatusCode::DataVersionMismatch,
            ErrorCode::ResourceExhausted | ErrorCode::NoMemory => IMStatusCode::ResourceExhausted,
            ErrorCode::FailSafeRequired => IMStatusCode::FailSafeRequired,
            ErrorCode::NeedsTimedInteraction => IMStatusCode::NeedsTimedInteraction,
            ErrorCode::ConstraintError | ErrorCode::TLVUnexpectedNull => {
                IMStatusCode::ConstraintError
            }
            ErrorCode::DynamicConstraintError => IMStatusCode::DynamicConstraintError,
            ErrorCode::NotFound => IMStatusCode::NotFound,
            ErrorCode::AlreadyExists => IMStatusCode::AlreadyExists,
            ErrorCode::InvalidTransportType => IMStatusCode::InvalidTransportType,
            ErrorCode::InvalidInState => IMStatusCode::InvalidInState,
            ErrorCode::Failure => IMStatusCode::Failure,
            _ => IMStatusCode::Failure,
        }
    }
}

impl From<Error> for IMStatusCode {
    fn from(value: Error) -> Self {
        Self::from(value.code())
    }
}

impl IMStatusCode {
    /// Convert a non-success IM status code to an `ErrorCode`.
    ///
    /// Returns `None` for `Success`, since success is not an error.
    pub fn to_error_code(self) -> Option<ErrorCode> {
        match self {
            Self::Success => None,
            Self::UnsupportedAccess => Some(ErrorCode::UnsupportedAccess),
            Self::InvalidAction => Some(ErrorCode::InvalidAction),
            Self::UnsupportedCommand => Some(ErrorCode::CommandNotFound),
            Self::InvalidCommand => Some(ErrorCode::InvalidCommand),
            Self::UnsupportedAttribute => Some(ErrorCode::AttributeNotFound),
            Self::ConstraintError => Some(ErrorCode::ConstraintError),
            Self::DynamicConstraintError => Some(ErrorCode::DynamicConstraintError),
            Self::ResourceExhausted => Some(ErrorCode::ResourceExhausted),
            Self::NotFound => Some(ErrorCode::NotFound),
            Self::AlreadyExists => Some(ErrorCode::AlreadyExists),
            Self::InvalidDataType => Some(ErrorCode::InvalidDataType),
            Self::DataVersionMismatch => Some(ErrorCode::DataVersionMismatch),
            Self::Busy => Some(ErrorCode::Busy),
            Self::UnsupportedNode => Some(ErrorCode::NodeNotFound),
            Self::UnsupportedEndpoint => Some(ErrorCode::EndpointNotFound),
            Self::UnsupportedCluster => Some(ErrorCode::ClusterNotFound),
            Self::UnsupportedEvent => Some(ErrorCode::EventNotFound),
            Self::NeedsTimedInteraction => Some(ErrorCode::NeedsTimedInteraction),
            Self::FailSafeRequired => Some(ErrorCode::FailSafeRequired),
            Self::InvalidTransportType => Some(ErrorCode::InvalidTransportType),
            Self::InvalidInState => Some(ErrorCode::InvalidInState),
            _ => Some(ErrorCode::Failure),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn code_is_one_byte() {
        // `InvalidResponse` takes one of the values that `IMStatusCode` leaves unused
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
            ImError::for_status(IMStatusCode::UnsupportedAttribute).code(),
            ImErrorCode::Status(IMStatusCode::UnsupportedAttribute)
        );
        // `Success` carries no data
        assert_eq!(
            ImError::for_status(IMStatusCode::Success).code(),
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
            IMStatusCode::Failure,
            IMStatusCode::UnsupportedNode,
            IMStatusCode::UnsupportedEndpoint,
            IMStatusCode::UnsupportedCluster,
            IMStatusCode::UnsupportedAttribute,
            IMStatusCode::UnsupportedCommand,
            IMStatusCode::UnsupportedEvent,
            IMStatusCode::InvalidAction,
            IMStatusCode::InvalidCommand,
            IMStatusCode::InvalidDataType,
            IMStatusCode::UnsupportedAccess,
            IMStatusCode::Busy,
            IMStatusCode::DataVersionMismatch,
            IMStatusCode::ResourceExhausted,
            IMStatusCode::FailSafeRequired,
            IMStatusCode::NeedsTimedInteraction,
            IMStatusCode::ConstraintError,
            IMStatusCode::DynamicConstraintError,
            IMStatusCode::NotFound,
            IMStatusCode::AlreadyExists,
            IMStatusCode::InvalidTransportType,
            IMStatusCode::InvalidInState,
        ] {
            assert_eq!(IMStatusCode::from(code.to_error_code().unwrap()), code);
        }
        assert_eq!(IMStatusCode::Success.to_error_code(), None);
        assert_eq!(
            IMStatusCode::Timeout.to_error_code(),
            Some(ErrorCode::Failure)
        );
        assert_eq!(
            IMStatusCode::from(ErrorCode::NoSpace),
            IMStatusCode::Failure
        );
    }

    #[test]
    fn bridge_to_legacy_error() {
        let legacy = |code: ImErrorCode| Error::from(ImError::new(code)).code();

        assert_eq!(
            legacy(ImErrorCode::Status(IMStatusCode::UnsupportedAttribute)),
            ErrorCode::AttributeNotFound
        );
        assert_eq!(
            legacy(ImErrorCode::Status(IMStatusCode::Busy)),
            ErrorCode::Busy
        );
        // A status without a legacy code of its own
        assert_eq!(
            legacy(ImErrorCode::Status(IMStatusCode::Timeout)),
            ErrorCode::Failure
        );
        assert_eq!(legacy(ImErrorCode::InvalidResponse), ErrorCode::InvalidData);
    }
}
