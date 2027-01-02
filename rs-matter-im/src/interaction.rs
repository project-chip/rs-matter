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

//! The error that ends an interaction, and what it is answered with.

use crate::dm::{DmError, DmErrorCode};
use crate::error::ErrorCode;
use crate::tlv::TlvError;
use crate::transport::{TransportError, TransportErrorCode};
use crate::ImStatusErrorCode;

crate::utils::error_type!(
    /// The error that ends an interaction, for the functions which process a request.
    ///
    /// Either the peer is told a status instead of the response, or the exchange failed
    /// and nobody can be told. [`InteractionModel::handle`](crate::InteractionModel::handle)
    /// tells the two apart.
    ///
    /// Not for what concerns a single path of the request: that one gets its status in the
    /// response, and the interaction goes on. So neither `DmError` nor `TlvError` converts
    /// into it. See [`undecodable`], [`unwritable`], [`request_failed`] and
    /// [`report_failed`].
    pub(crate) InteractionError, InteractionErrorCode
);

/// The code of an [`InteractionError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum InteractionErrorCode {
    // The `Transport..` codes are those of `TransportErrorCode`, in the same order. Not
    // `Transport(TransportErrorCode)`: with two variants that hold a code, this one would
    // take two bytes. `code_is_one_byte` below checks it.
    TransportNoSession,
    TransportTxTimeout,
    TransportRxTimeout,
    TransportNotFound,
    TransportResourceExhausted,
    TransportInvalidState,
    TransportInvalidMessage,
    TransportBufferTooSmall,
    TransportCrypto,
    TransportPersist,
    /// The peer is told this status.
    Status(ImStatusErrorCode),
}

impl InteractionErrorCode {
    /// The status to tell the peer, or else the error of the exchange.
    pub const fn status(self) -> Result<ImStatusErrorCode, TransportErrorCode> {
        Err(match self {
            Self::Status(status) => return Ok(status),
            Self::TransportNoSession => TransportErrorCode::NoSession,
            Self::TransportTxTimeout => TransportErrorCode::TxTimeout,
            Self::TransportRxTimeout => TransportErrorCode::RxTimeout,
            Self::TransportNotFound => TransportErrorCode::NotFound,
            Self::TransportResourceExhausted => TransportErrorCode::ResourceExhausted,
            Self::TransportInvalidState => TransportErrorCode::InvalidState,
            Self::TransportInvalidMessage => TransportErrorCode::InvalidMessage,
            Self::TransportBufferTooSmall => TransportErrorCode::BufferTooSmall,
            Self::TransportCrypto => TransportErrorCode::Crypto,
            Self::TransportPersist => TransportErrorCode::Persist,
        })
    }
}

impl From<TransportErrorCode> for InteractionErrorCode {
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

crate::utils::error_from!(TransportError => InteractionError);

/// So that a `?` on a status ends the interaction with it.
impl From<ImStatusErrorCode> for InteractionError {
    crate::utils::__error_track_caller! {
        fn from(status: ImStatusErrorCode) -> Self {
            Self::new(InteractionErrorCode::Status(status))
        }
    }
}

/// For the decoding of a request, or of a later message of the peer.
///
/// A message that cannot be decoded is answered with `INVALID_ACTION`. Not a `From`, as it
/// would also give this answer when it is the response that cannot be written.
pub(crate) fn undecodable(err: TlvError) -> InteractionError {
    err.convert(InteractionErrorCode::Status(
        ImStatusErrorCode::InvalidAction,
    ))
    .into()
}

/// For the writing of a response, when it does not fit in a message and cannot be split.
///
/// The peer did nothing wrong, so it is told `FAILURE`. Not a `From`, as it would also give
/// this answer when it is the request that cannot be decoded.
pub(crate) fn unwritable(err: TlvError) -> InteractionError {
    err.convert(InteractionErrorCode::Status(ImStatusErrorCode::Failure))
        .into()
}

/// For a `DmError` that is not about a path, or whose path cannot be given a status.
///
/// - `NoTransaction`: the session of the request is gone, and with it the peer to answer
/// - A TLV error: as for [`unwritable`], not even the status of the path fits
///
/// Not a `From`, as it would end the interaction on a `?` with the error of one path.
pub(crate) fn request_failed(err: DmError) -> InteractionError {
    let code = match err.code() {
        DmErrorCode::NoTransaction => InteractionErrorCode::TransportNoSession,
        DmErrorCode::Status(status) => InteractionErrorCode::Status(status),
        _ => InteractionErrorCode::Status(ImStatusErrorCode::Failure),
    };

    err.convert(code).into()
}

/// For the `DmError` of a [`ReportDataHandler`](crate::ReportDataHandler).
///
/// Unlike for [`request_failed`], a TLV error is about the data of the peer, so it is
/// answered as for [`undecodable`].
pub(crate) fn report_failed(err: DmError) -> InteractionError {
    match err.code() {
        DmErrorCode::TlvMalformed
        | DmErrorCode::TlvTypeMismatch
        | DmErrorCode::TlvNotFound
        | DmErrorCode::TlvUnexpectedNull
        | DmErrorCode::TlvInvalidValue
        | DmErrorCode::TlvCapacityExceeded => err
            .convert(InteractionErrorCode::Status(
                ImStatusErrorCode::InvalidAction,
            ))
            .into(),
        _ => request_failed(err),
    }
}

// TODO: Remove this bridge together with the legacy `Error`. Only `error_type!` needs it.
impl From<InteractionErrorCode> for ErrorCode {
    fn from(code: InteractionErrorCode) -> Self {
        match code.status() {
            Ok(status) => status.to_error_code(),
            Err(code) => code.into(),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::tlv::TlvErrorCode;

    use super::*;

    #[test]
    fn code_is_one_byte() {
        assert_eq!(size_of::<InteractionErrorCode>(), 1);
    }

    #[test]
    fn transport_codes_survive() {
        for code in [
            TransportErrorCode::NoSession,
            TransportErrorCode::TxTimeout,
            TransportErrorCode::RxTimeout,
            TransportErrorCode::NotFound,
            TransportErrorCode::ResourceExhausted,
            TransportErrorCode::InvalidState,
            TransportErrorCode::InvalidMessage,
            TransportErrorCode::BufferTooSmall,
            TransportErrorCode::Crypto,
            TransportErrorCode::Persist,
        ] {
            assert_eq!(InteractionErrorCode::from(code).status(), Err(code));
        }
    }

    #[test]
    fn statuses() {
        let status = |err: InteractionError| err.code().status();
        let no_space = || TlvError::from(TlvErrorCode::NoSpace);

        assert_eq!(
            status(ImStatusErrorCode::Busy.into()),
            Ok(ImStatusErrorCode::Busy)
        );
        assert_eq!(
            status(undecodable(TlvErrorCode::NotFound.into())),
            Ok(ImStatusErrorCode::InvalidAction)
        );
        assert_eq!(
            status(unwritable(no_space())),
            Ok(ImStatusErrorCode::Failure)
        );
        assert_eq!(
            status(request_failed(no_space().into())),
            Ok(ImStatusErrorCode::Failure)
        );
        assert_eq!(
            status(request_failed(DmErrorCode::NoTransaction.into())),
            Err(TransportErrorCode::NoSession)
        );
        assert_eq!(
            status(report_failed(ImStatusErrorCode::InvalidSubscription.into())),
            Ok(ImStatusErrorCode::InvalidSubscription)
        );
        assert_eq!(
            status(report_failed(DmErrorCode::TlvTypeMismatch.into())),
            Ok(ImStatusErrorCode::InvalidAction)
        );
        assert_eq!(
            status(report_failed(no_space().into())),
            Ok(ImStatusErrorCode::Failure)
        );
    }
}
