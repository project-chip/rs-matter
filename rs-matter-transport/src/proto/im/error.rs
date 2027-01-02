/*
 *
 *    Copyright (c) 2027 Project CHIP Authors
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

//! The error of the Interaction Model client.

use core::num::NonZeroU8;

use crate::error::{TransportError, TransportErrorCode};
use crate::im::{ImError, ImErrorCode, ImStatusErrorCode};
use crate::tlv::{TlvError, TlvErrorCode};

// Only for the bridge to the legacy `Error` below
use crate::utils::error::ErrorCode;

rs_matter_utils::error_type!(
    /// The error of a request to another node: the exchange failed, or the peer did
    /// not answer with what was asked for.
    ///
    /// Only for the client side. A node that answers a request puts the errors of the
    /// Interaction Model in its response, and they do not end the exchange. So it does
    /// not convert into `TransportError` or `DmError`: a cluster handler that asks another
    /// node decides itself which status its own peer gets.
    pub ImClientError, ImClientErrorCode
);

/// The errors of the Interaction Model client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ImClientErrorCode {
    // The codes of `ImErrorCode` are first, in the same order, and `Status` is last in both.
    // So they have the same values as there, and `From<ImErrorCode>` compiles to nothing.
    /// The response cannot be decoded, or lacks what was asked for.
    InvalidResponse,
    /// The peer answered with the status `0x02` of the cluster, together with `FAILURE`.
    ///
    /// What it means depends on the cluster, see [`cluster_status`](Self::cluster_status).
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
    // The `Transport..` codes are those of `TransportErrorCode`, in the same order. Not
    // `Transport(TransportErrorCode)`: with two variants that hold a code, this one would
    // take two bytes. `code_is_one_byte` below checks it.
    /// The exchange failed with [`TransportErrorCode::NoSession`].
    TransportNoSession,
    /// The exchange failed with [`TransportErrorCode::TxTimeout`]. The peer may have
    /// processed the request nevertheless.
    TransportTxTimeout,
    /// The exchange failed with [`TransportErrorCode::RxTimeout`]. The peer may have
    /// processed the request nevertheless.
    TransportRxTimeout,
    /// The exchange failed with [`TransportErrorCode::NotFound`].
    TransportNotFound,
    /// The exchange failed with [`TransportErrorCode::ResourceExhausted`].
    TransportResourceExhausted,
    /// The exchange failed with [`TransportErrorCode::InvalidState`].
    TransportInvalidState,
    /// The exchange failed with [`TransportErrorCode::InvalidMessage`].
    TransportInvalidMessage,
    /// The exchange failed with [`TransportErrorCode::BufferTooSmall`], or the request
    /// does not fit in its buffer.
    TransportBufferTooSmall,
    /// The exchange failed with [`TransportErrorCode::Crypto`].
    TransportCrypto,
    /// The exchange failed with [`TransportErrorCode::Persist`].
    TransportPersist,
    /// The session for the request could not be established: the peer refused it, or did
    /// not prove who it is. The reason is in the log.
    ///
    /// If the peer did not answer, or was not found, it is one of the `Transport..` codes.
    Session,
    /// The peer answered with this status.
    Status(ImStatusErrorCode),
}

impl ImClientError {
    /// Whether the peer stopped answering, see
    /// [`TransportError::is_peer_unresponsive`].
    pub fn is_peer_unresponsive(&self) -> bool {
        matches!(
            self.code(),
            ImClientErrorCode::TransportTxTimeout | ImClientErrorCode::TransportRxTimeout
        )
    }
}

impl ImClientErrorCode {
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
}

impl From<TransportErrorCode> for ImClientErrorCode {
    fn from(code: TransportErrorCode) -> Self {
        match code {
            TransportErrorCode::NoSession => Self::TransportNoSession,
            TransportErrorCode::TxTimeout => Self::TransportTxTimeout,
            TransportErrorCode::RxTimeout => Self::TransportRxTimeout,
            TransportErrorCode::NotFound => Self::TransportNotFound,
            TransportErrorCode::ResourceExhausted => Self::TransportResourceExhausted,
            TransportErrorCode::InvalidState => Self::TransportInvalidState,
            TransportErrorCode::InvalidMessage => Self::TransportInvalidMessage,
            TransportErrorCode::BufferTooSmall => Self::TransportBufferTooSmall,
            TransportErrorCode::Crypto => Self::TransportCrypto,
            TransportErrorCode::Persist => Self::TransportPersist,
        }
    }
}

rs_matter_utils::error_from!(TransportError => ImClientError);

impl From<ImErrorCode> for ImClientErrorCode {
    fn from(code: ImErrorCode) -> Self {
        match code {
            ImErrorCode::Status(status) => Self::Status(status),
            ImErrorCode::InvalidResponse => Self::InvalidResponse,
            ImErrorCode::ClusterSpecific02 => Self::ClusterSpecific02,
            ImErrorCode::ClusterSpecific03 => Self::ClusterSpecific03,
            ImErrorCode::ClusterSpecific04 => Self::ClusterSpecific04,
            ImErrorCode::ClusterSpecific05 => Self::ClusterSpecific05,
            ImErrorCode::ClusterSpecific06 => Self::ClusterSpecific06,
            ImErrorCode::ClusterSpecific07 => Self::ClusterSpecific07,
            ImErrorCode::ClusterSpecific08 => Self::ClusterSpecific08,
            ImErrorCode::ClusterSpecific09 => Self::ClusterSpecific09,
            ImErrorCode::ClusterSpecific0A => Self::ClusterSpecific0A,
            ImErrorCode::ClusterSpecific0B => Self::ClusterSpecific0B,
            ImErrorCode::ClusterSpecific0C => Self::ClusterSpecific0C,
            ImErrorCode::ClusterSpecific0D => Self::ClusterSpecific0D,
            ImErrorCode::ClusterSpecific0E => Self::ClusterSpecific0E,
            ImErrorCode::ClusterSpecific0F => Self::ClusterSpecific0F,
            ImErrorCode::ClusterSpecific10 => Self::ClusterSpecific10,
        }
    }
}

rs_matter_utils::error_from!(ImError => ImClientError);

rs_matter_utils::error_from!(
    /// `NoSpace` is about the request being built, every other code about the response.
    TlvError => ImClientError, |err| {
        let code = match err.code() {
            TlvErrorCode::NoSpace => ImClientErrorCode::TransportBufferTooSmall,
            _ => ImClientErrorCode::InvalidResponse,
        };

        err.convert(code).into()
    }
);

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `ImClientError`.
impl From<ImClientErrorCode> for ErrorCode {
    fn from(code: ImClientErrorCode) -> Self {
        match code {
            ImClientErrorCode::TransportNoSession => TransportErrorCode::NoSession.into(),
            ImClientErrorCode::TransportTxTimeout => TransportErrorCode::TxTimeout.into(),
            ImClientErrorCode::TransportRxTimeout => TransportErrorCode::RxTimeout.into(),
            ImClientErrorCode::TransportNotFound => TransportErrorCode::NotFound.into(),
            ImClientErrorCode::TransportResourceExhausted => {
                TransportErrorCode::ResourceExhausted.into()
            }
            ImClientErrorCode::TransportInvalidState => TransportErrorCode::InvalidState.into(),
            ImClientErrorCode::TransportInvalidMessage => TransportErrorCode::InvalidMessage.into(),
            ImClientErrorCode::TransportBufferTooSmall => TransportErrorCode::BufferTooSmall.into(),
            ImClientErrorCode::TransportCrypto => TransportErrorCode::Crypto.into(),
            ImClientErrorCode::TransportPersist => TransportErrorCode::Persist.into(),
            ImClientErrorCode::Session => ErrorCode::NoSession,
            ImClientErrorCode::Status(status) => status.to_error_code(),
            ImClientErrorCode::InvalidResponse => ErrorCode::InvalidData,
            ImClientErrorCode::ClusterSpecific02
            | ImClientErrorCode::ClusterSpecific03
            | ImClientErrorCode::ClusterSpecific04
            | ImClientErrorCode::ClusterSpecific05
            | ImClientErrorCode::ClusterSpecific06
            | ImClientErrorCode::ClusterSpecific07
            | ImClientErrorCode::ClusterSpecific08
            | ImClientErrorCode::ClusterSpecific09
            | ImClientErrorCode::ClusterSpecific0A
            | ImClientErrorCode::ClusterSpecific0B
            | ImClientErrorCode::ClusterSpecific0C
            | ImClientErrorCode::ClusterSpecific0D
            | ImClientErrorCode::ClusterSpecific0E
            | ImClientErrorCode::ClusterSpecific0F
            | ImClientErrorCode::ClusterSpecific10 => ErrorCode::Failure,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::im::Status;

    use super::*;

    const TRANSPORT_CODES: &[(TransportErrorCode, ImClientErrorCode)] = &[
        (
            TransportErrorCode::NoSession,
            ImClientErrorCode::TransportNoSession,
        ),
        (
            TransportErrorCode::TxTimeout,
            ImClientErrorCode::TransportTxTimeout,
        ),
        (
            TransportErrorCode::RxTimeout,
            ImClientErrorCode::TransportRxTimeout,
        ),
        (
            TransportErrorCode::NotFound,
            ImClientErrorCode::TransportNotFound,
        ),
        (
            TransportErrorCode::ResourceExhausted,
            ImClientErrorCode::TransportResourceExhausted,
        ),
        (
            TransportErrorCode::InvalidState,
            ImClientErrorCode::TransportInvalidState,
        ),
        (
            TransportErrorCode::InvalidMessage,
            ImClientErrorCode::TransportInvalidMessage,
        ),
        (
            TransportErrorCode::BufferTooSmall,
            ImClientErrorCode::TransportBufferTooSmall,
        ),
        (
            TransportErrorCode::Crypto,
            ImClientErrorCode::TransportCrypto,
        ),
        (
            TransportErrorCode::Persist,
            ImClientErrorCode::TransportPersist,
        ),
    ];

    #[test]
    fn code_is_one_byte() {
        assert_eq!(core::mem::size_of::<ImClientErrorCode>(), 1);
    }

    /// With other values, `From<ImErrorCode>` is still correct, but takes more flash.
    #[test]
    fn im_codes_keep_their_values() {
        for code in [
            ImErrorCode::InvalidResponse,
            ImErrorCode::ClusterSpecific02,
            ImErrorCode::ClusterSpecific10,
            ImErrorCode::Status(ImStatusErrorCode::Failure),
            ImErrorCode::Status(ImStatusErrorCode::InvalidTransportType),
        ] {
            // SAFETY: both codes are one byte, which is always initialized
            let (from, into) = unsafe {
                (
                    core::mem::transmute::<ImErrorCode, u8>(code),
                    core::mem::transmute::<ImClientErrorCode, u8>(code.into()),
                )
            };

            assert_eq!(from, into, "{code:?}");
        }
    }

    #[test]
    fn transport_code_is_kept() {
        for (code, expected) in TRANSPORT_CODES {
            let err = ImClientError::from(TransportError::new(*code));

            assert_eq!(err.code(), *expected);
            assert_eq!(
                err.is_peer_unresponsive(),
                code.is_peer_unresponsive(),
                "{code:?}"
            );
            assert_eq!(ErrorCode::from(*expected), ErrorCode::from(*code));
        }
    }

    #[test]
    fn status_of_the_peer_is_kept() {
        // `PathsExhausted` has no legacy code
        for (code, expected) in [
            (
                ImErrorCode::Status(ImStatusErrorCode::PathsExhausted),
                ImClientErrorCode::Status(ImStatusErrorCode::PathsExhausted),
            ),
            (
                ImErrorCode::InvalidResponse,
                ImClientErrorCode::InvalidResponse,
            ),
        ] {
            assert_eq!(ImClientError::from(ImError::new(code)).code(), expected);
        }

        for status in (0x02..=0x10).map(NonZeroU8::new) {
            let err = Status::new(ImStatusErrorCode::Failure.into(), status)
                .result()
                .unwrap_err();
            let code = ImClientError::from(err).code();

            assert_eq!(code.cluster_status(), status);
            assert_eq!(ErrorCode::from(code), ErrorCode::Failure);
        }
    }

    #[test]
    fn tlv_error_is_about_the_request_or_the_response() {
        for (code, expected) in [
            (
                TlvErrorCode::NoSpace,
                ImClientErrorCode::TransportBufferTooSmall,
            ),
            (
                TlvErrorCode::TypeMismatch,
                ImClientErrorCode::InvalidResponse,
            ),
        ] {
            assert_eq!(
                ImClientError::from(TlvError::new(code)).code(),
                expected,
                "{code:?}"
            );
        }
    }
}
