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

//! The error of the Secure Channel protocol.

use crate::cert::CertError;
use crate::crypto::{CryptoError, CryptoSensitiveRef};
use crate::im::{ImClientError, ImClientErrorCode};
use crate::tlv::{TlvError, TlvErrorCode};
use crate::transport::{TransportError, TransportErrorCode};
use crate::utils::error::BufferError;
use crate::ScStatusErrorCode;

// Only for the bridge to the legacy `Error` below
use crate::utils::error::ErrorCode;

rs_matter_utils::error_type!(
    /// The error of a CASE or PASE handshake, and of the other messages of the Secure
    /// Channel protocol.
    ///
    /// `TransportError`, `TlvError` and `CryptoError` convert into it, as each of them
    /// ends the handshake, and the peer is told in one place. `CertError` does not: see
    /// `not_authenticated`. It does not convert into `DmError`, as little as
    /// `TransportError` does.
    pub ScError, ScErrorCode
);

/// The errors of the Secure Channel protocol.
///
/// The three `Status..` codes are the statuses with which the peer ended the handshake,
/// one for each [`ScStatusErrorCode`]. They are not for a status to send to the peer: that
/// follows from the other codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ScErrorCode {
    /// The exchange failed, or there is none: the peer does not answer, its address is
    /// not known, or there is no session and this node may not establish one.
    Transport(TransportErrorCode),
    // Not a `Status(ScStatusErrorCode)`: with a second variant that holds a code, this
    // enum takes two bytes, and the handshakes about 1 KB more flash. The test
    // `code_is_one_byte` below checks it.
    /// The peer is busy, e.g. with another handshake. It can be tried again later.
    StatusBusy,
    /// The peer does not know the fabric. It may have been removed from it.
    StatusNoSharedTrustRoots,
    /// The peer ended the handshake for any other reason. Its report is in the log.
    StatusInvalidParameter,
    /// The peer did not prove who it is: the passcode, a certificate, a signature or the
    /// node ID is not the right one.
    NotAuthenticated,
    /// The message of the peer cannot be decoded or decrypted, or is not the one
    /// expected.
    InvalidMessage,
    /// A crypto operation failed.
    Crypto,
    /// The fabric of the handshake does not exist, or its IPK key set.
    NoFabric,
    /// A session over TCP was asked for, and the peer does not support TCP.
    TransportNotSupported,
}

impl ScError {
    /// Whether the peer stopped answering, see
    /// [`TransportError::is_peer_unresponsive`]. It is then worth trying another address
    /// of the peer.
    pub fn is_peer_unresponsive(&self) -> bool {
        matches!(self.code(), ScErrorCode::Transport(code) if code.is_peer_unresponsive())
    }
}

impl ScErrorCode {
    /// The code for a status with which the peer ended the handshake.
    ///
    /// Not a `From` impl: a `?` on a status meant for the peer would use it.
    pub(crate) const fn for_status(status: ScStatusErrorCode) -> Self {
        match status {
            ScStatusErrorCode::Busy => Self::StatusBusy,
            ScStatusErrorCode::NoSharedTrustRoots => Self::StatusNoSharedTrustRoots,
            ScStatusErrorCode::InvalidParameter => Self::StatusInvalidParameter,
        }
    }
}

impl From<TransportErrorCode> for ScErrorCode {
    fn from(code: TransportErrorCode) -> Self {
        Self::Transport(code)
    }
}

rs_matter_utils::error_from!(TransportError => ScError);

impl From<TlvErrorCode> for ScErrorCode {
    fn from(code: TlvErrorCode) -> Self {
        match code {
            TlvErrorCode::NoSpace => Self::Transport(TransportErrorCode::BufferTooSmall),
            _ => Self::InvalidMessage,
        }
    }
}

rs_matter_utils::error_from!(TlvError => ScError);

rs_matter_utils::error_from!(CryptoError => ScError, |err| {
    err.convert(ScErrorCode::Crypto).into()
});

rs_matter_utils::error_from!(
    /// For a request that first has to establish the session it is sent over, see
    /// [`ExchangeInitiator::initiate`](crate::ExchangeInitiator::initiate).
    ///
    /// With `alloc` and `backtrace`, the `ScError` is kept as the source.
    ScError => ImClientError, |err| {
        let code = match err.code() {
            ScErrorCode::Transport(code) => code.into(),
            _ => ImClientErrorCode::Session,
        };

        err.convert(code).into()
    }
);

/// The error for a certificate of the peer that cannot be read or verified.
///
/// Not a `From` impl, as it is wrong for a certificate of this node. The log has the
/// reason, which the code does not keep.
pub(crate) fn not_authenticated(err: CertError) -> ScError {
    warn!("The certificate of the peer is not accepted: {}", err);

    err.convert(ScErrorCode::NotAuthenticated).into()
}

/// A field of a message of the peer, which must have exactly `N` bytes.
///
/// A `?` on `try_new` would give `Crypto`, where the message is to blame.
pub(crate) fn fixed_len_field<const N: usize>(
    data: &[u8],
) -> Result<CryptoSensitiveRef<'_, N>, ScError> {
    CryptoSensitiveRef::try_new(data).map_err(|err| err.convert(ScErrorCode::InvalidMessage).into())
}

/// The error for a message of this node that does not fit in its buffer.
///
/// Not a `From` impl, as a `BufferError` of a message of the peer is `InvalidMessage`.
pub(crate) fn no_room(err: BufferError) -> ScError {
    err.convert(ScErrorCode::Transport(TransportErrorCode::BufferTooSmall))
        .into()
}

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `ScError`.
impl From<ScErrorCode> for ErrorCode {
    fn from(code: ScErrorCode) -> Self {
        match code {
            ScErrorCode::Transport(code) => code.into(),
            ScErrorCode::StatusBusy => ErrorCode::Busy,
            ScErrorCode::StatusNoSharedTrustRoots => ErrorCode::NoSharedTrustRoots,
            ScErrorCode::StatusInvalidParameter | ScErrorCode::NotAuthenticated => {
                ErrorCode::Invalid
            }
            ScErrorCode::InvalidMessage | ScErrorCode::Crypto => ErrorCode::InvalidData,
            ScErrorCode::NoFabric => ErrorCode::NotFound,
            ScErrorCode::TransportNotSupported => ErrorCode::NoNetworkInterface,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    /// See the comment on the `Status..` codes in `ScErrorCode`.
    #[test]
    fn code_is_one_byte() {
        assert_eq!(core::mem::size_of::<ScErrorCode>(), 1);
    }

    #[test]
    fn is_peer_unresponsive_only_for_timeouts() {
        for (code, expected) in [
            (ScErrorCode::Transport(TransportErrorCode::TxTimeout), true),
            (ScErrorCode::Transport(TransportErrorCode::NotFound), false),
            (ScErrorCode::StatusBusy, false),
            (ScErrorCode::NotAuthenticated, false),
        ] {
            assert_eq!(
                ScError::new(code).is_peer_unresponsive(),
                expected,
                "{code:?}"
            );
        }
    }

    #[test]
    fn a_request_fails_with_its_session() {
        for (code, expected) in [
            (
                ScErrorCode::Transport(TransportErrorCode::RxTimeout),
                ImClientErrorCode::TransportRxTimeout,
            ),
            (ScErrorCode::NotAuthenticated, ImClientErrorCode::Session),
            (ScErrorCode::StatusBusy, ImClientErrorCode::Session),
        ] {
            assert_eq!(ImClientError::from(ScError::new(code)).code(), expected);
        }
    }

    #[test]
    fn a_message_without_room_is_not_invalid() {
        assert_eq!(
            ScError::from(TlvError::new(TlvErrorCode::NoSpace)).code(),
            ScErrorCode::Transport(TransportErrorCode::BufferTooSmall)
        );
        assert_eq!(
            fixed_len_field::<4>(&[0; 3]).unwrap_err().code(),
            ScErrorCode::InvalidMessage
        );
    }
}
