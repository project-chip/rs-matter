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

use core::num::NonZeroU8;

use crate::tlv::{TlvError, TlvErrorCode};
use crate::{ImStatusCode, ImStatusErrorCode, Status};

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
    // `ImClientErrorCode` starts with the same codes in the same order, and has `Status` last
    // too. So each code has the same value there, and converting into it compiles to nothing.
    /// The response cannot be decoded, or lacks what was asked for.
    InvalidResponse,
    /// The peer answered with the status `0x02` of the cluster, together with `FAILURE`.
    ///
    /// What it means depends on the cluster, see [`cluster_status`](Self::cluster_status).
    // Flat, because this enum would take two bytes with a second variant that
    // holds another code
    ClusterSpecific02,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific03,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific04,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific05,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific06,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific07,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific08,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific09,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific0A,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific0B,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific0C,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific0D,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific0E,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific0F,
    /// See [`ClusterSpecific02`](Self::ClusterSpecific02).
    ClusterSpecific10,
    /// The peer answered with this status.
    Status(ImStatusErrorCode),
}

impl ImErrorCode {
    /// The status of the cluster, if this code is one of `ClusterSpecific..`.
    ///
    /// `from_cluster_status` of the generated enum with the status codes of the cluster
    /// gives its name, e.g. `StatusCode::from_cluster_status`.
    pub const fn cluster_status(self) -> Option<NonZeroU8> {
        NonZeroU8::new(match self {
            Self::ClusterSpecific02 => 0x02,
            Self::ClusterSpecific03 => 0x03,
            Self::ClusterSpecific04 => 0x04,
            Self::ClusterSpecific05 => 0x05,
            Self::ClusterSpecific06 => 0x06,
            Self::ClusterSpecific07 => 0x07,
            Self::ClusterSpecific08 => 0x08,
            Self::ClusterSpecific09 => 0x09,
            Self::ClusterSpecific0A => 0x0A,
            Self::ClusterSpecific0B => 0x0B,
            Self::ClusterSpecific0C => 0x0C,
            Self::ClusterSpecific0D => 0x0D,
            Self::ClusterSpecific0E => 0x0E,
            Self::ClusterSpecific0F => 0x0F,
            Self::ClusterSpecific10 => 0x10,
            _ => 0,
        })
    }

    /// The code for a status of a cluster, or `None` if no cluster can have it.
    const fn for_cluster_status(status: NonZeroU8) -> Option<Self> {
        Some(match status.get() {
            0x02 => Self::ClusterSpecific02,
            0x03 => Self::ClusterSpecific03,
            0x04 => Self::ClusterSpecific04,
            0x05 => Self::ClusterSpecific05,
            0x06 => Self::ClusterSpecific06,
            0x07 => Self::ClusterSpecific07,
            0x08 => Self::ClusterSpecific08,
            0x09 => Self::ClusterSpecific09,
            0x0A => Self::ClusterSpecific0A,
            0x0B => Self::ClusterSpecific0B,
            0x0C => Self::ClusterSpecific0C,
            0x0D => Self::ClusterSpecific0D,
            0x0E => Self::ClusterSpecific0E,
            0x0F => Self::ClusterSpecific0F,
            0x10 => Self::ClusterSpecific10,
            _ => return None,
        })
    }
}

impl Status {
    rs_matter_utils::__error_track_caller! {
        /// `Ok(())` for `Success`, and `Err` with the failure otherwise.
        ///
        /// `FAILURE` with a status of the cluster is one of `ImErrorCode::ClusterSpecific..`,
        /// and any other failure is `ImErrorCode::Status`.
        pub fn result(&self) -> Result<(), ImError> {
            let ImStatusCode::Error(status) = self.status else {
                return Ok(());
            };

            // No failure other than `FAILURE` comes with a status of the cluster
            let code = self
                .cluster_status
                .filter(|_| status == ImStatusErrorCode::Failure)
                .and_then(ImErrorCode::for_cluster_status)
                .unwrap_or(ImErrorCode::Status(status));

            Err(code.into())
        }
    }
}

impl ImError {
    /// The error for a status the peer answered with in place of data.
    ///
    /// `Success` is not an error, so it is never a `Status`: answering with it in
    /// place of data leaves out the data, which is an `InvalidResponse`. Where
    /// `Success` is a valid answer, e.g. for a write, use [`Status::result`].
    pub(crate) fn for_status(status: Status) -> Self {
        match status.result() {
            Ok(()) => ImErrorCode::InvalidResponse.into(),
            Err(err) => err,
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
            ImErrorCode::Status(status) => status.to_error_code(),
            ImErrorCode::InvalidResponse => ErrorCode::InvalidData,
            ImErrorCode::ClusterSpecific02
            | ImErrorCode::ClusterSpecific03
            | ImErrorCode::ClusterSpecific04
            | ImErrorCode::ClusterSpecific05
            | ImErrorCode::ClusterSpecific06
            | ImErrorCode::ClusterSpecific07
            | ImErrorCode::ClusterSpecific08
            | ImErrorCode::ClusterSpecific09
            | ImErrorCode::ClusterSpecific0A
            | ImErrorCode::ClusterSpecific0B
            | ImErrorCode::ClusterSpecific0C
            | ImErrorCode::ClusterSpecific0D
            | ImErrorCode::ClusterSpecific0E
            | ImErrorCode::ClusterSpecific0F
            | ImErrorCode::ClusterSpecific10 => ErrorCode::Failure,
        }
    }
}

/// The statuses that have a legacy `ErrorCode` of their own.
///
/// A table rather than a `match`, to save flash: the values of the statuses have
/// gaps, so a `match` on them compiles to many comparisons.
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

    /// A failure with this status of the cluster.
    fn failure(cluster_status: u8) -> Status {
        Status::new(
            ImStatusErrorCode::Failure.into(),
            NonZeroU8::new(cluster_status),
        )
    }

    #[test]
    fn code_is_one_byte() {
        // The flat codes take values that `ImStatusErrorCode` leaves unused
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
        assert_eq!(
            ImError::for_status(failure(0x04)).code(),
            ImErrorCode::ClusterSpecific04
        );
        // `Success` carries no data
        assert_eq!(
            ImError::for_status(ImStatusCode::Success.into()).code(),
            ImErrorCode::InvalidResponse
        );
    }

    #[test]
    fn status_of_the_cluster_is_kept() {
        for status in 0x02..=0x10 {
            let code = failure(status).result().unwrap_err().code();

            assert_eq!(code.cluster_status(), NonZeroU8::new(status));
            assert_eq!(ErrorCode::from(code), ErrorCode::Failure);
        }

        // No cluster can have these, so what is left is the other status
        for status in [0x01, 0x11, 0xFF] {
            let code = failure(status).result().unwrap_err().code();

            assert_eq!(code, ImErrorCode::Status(ImStatusErrorCode::Failure));
            assert_eq!(code.cluster_status(), None);
        }

        // A status of the cluster does not hide a status other than `FAILURE`
        let denied = Status::new(
            ImStatusErrorCode::AccessRestricted.into(),
            NonZeroU8::new(0x02),
        );
        assert_eq!(
            denied.result().unwrap_err().code(),
            ImErrorCode::Status(ImStatusErrorCode::AccessRestricted)
        );

        // A cluster may define a status that comes with `Success`
        let success = Status::new(ImStatusCode::Success, NonZeroU8::new(0x02));
        assert!(success.result().is_ok());
    }

    #[test]
    fn legacy_status_mapping() {
        for (status, code) in LEGACY_CODES {
            assert_eq!(status.to_error_code(), code);
        }
        // Without a legacy code of its own
        assert_eq!(
            ImStatusErrorCode::Timeout.to_error_code(),
            ErrorCode::Failure
        );
        assert_eq!(ImStatusCode::Success.to_error_code(), None);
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
