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

//! The error of the exchanges and the sessions.
//!
//! The networks and mDNS have an error of their own, see
//! [`NetworkError`](crate::network::NetworkError).

use crate::crypto::CryptoError;
use crate::utils::error::{BufferError, BufferErrorCode};

// Only for the bridge to the legacy `Error` below
use crate::utils::error::ErrorCode;

rs_matter_utils::error_type!(
    /// The error of an exchange: a conversation with a peer that cannot start or
    /// cannot go on.
    ///
    /// It is about this one exchange. The transport, and the other exchanges, go on.
    ///
    /// No other error converts into it, e.g. not `TlvError`, `ImError`, `DmError`,
    /// `BufferError`, `CryptoError` or `PersistError`. It does not convert into `DmError`
    /// either. A `?` would end the exchange, where such an error is often to be handled,
    /// or to be put in the response as a status. Where one does end the exchange, convert
    /// it with `convert`, and say why.
    ///
    /// The error of a request to another node is
    /// [`ImClientError`](crate::im::ImClientError).
    pub TransportError, TransportErrorCode
);

/// The errors of the exchanges and the sessions.
///
/// A code that says what the peer did is only about the message in question: it does
/// not say that the peer is at fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum TransportErrorCode {
    /// The session no longer exists, or does not take new exchanges. The peer may
    /// have closed it, or it was removed to make room, or with its fabric.
    NoSession,
    /// The peer did not acknowledge a message, however often it was sent.
    TxTimeout,
    /// The peer did not reply in time.
    RxTimeout,
    /// There is nobody to talk to: mDNS did not find the node, or the fabric or the
    /// keys of the group do not exist.
    NotFound,
    /// There is no room for another session or exchange.
    ResourceExhausted,
    /// The call does not fit the state of the exchange or the session, e.g. it waits
    /// for a message while one it sent is not acknowledged yet.
    InvalidState,
    /// The message of the peer cannot be decoded, or is not the one expected.
    InvalidMessage,
    /// A message does not fit in its buffer.
    BufferTooSmall,
    /// A crypto operation failed that the session or the exchange cannot do without: its
    /// keys, its random numbers, or the encryption of its messages.
    Crypto,
    /// The counter of the group messages could not be stored, so the message is not
    /// sent: after a restart, its counter could be used again.
    Persist,
}

impl TransportError {
    /// Whether the peer stopped answering: it did not acknowledge a message
    /// (`TxTimeout`), or did not reply (`RxTimeout`).
    ///
    /// It is then worth trying another address of the peer. Any other error is about
    /// this node, or about what the peer did answer.
    pub fn is_peer_unresponsive(&self) -> bool {
        self.code().is_peer_unresponsive()
    }
}

impl TransportErrorCode {
    /// See [`TransportError::is_peer_unresponsive`].
    pub const fn is_peer_unresponsive(self) -> bool {
        matches!(self, Self::TxTimeout | Self::RxTimeout)
    }
}

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `TransportError`.
impl From<TransportErrorCode> for ErrorCode {
    fn from(code: TransportErrorCode) -> Self {
        match code {
            TransportErrorCode::NoSession => ErrorCode::NoSession,
            TransportErrorCode::TxTimeout => ErrorCode::TxTimeout,
            TransportErrorCode::RxTimeout => ErrorCode::RxTimeout,
            TransportErrorCode::NotFound => ErrorCode::NotFound,
            TransportErrorCode::ResourceExhausted => ErrorCode::ResourceExhausted,
            TransportErrorCode::InvalidState => ErrorCode::InvalidState,
            TransportErrorCode::InvalidMessage | TransportErrorCode::Crypto => {
                ErrorCode::InvalidData
            }
            TransportErrorCode::BufferTooSmall => ErrorCode::BufferTooSmall,
            TransportErrorCode::Persist => ErrorCode::StdIoError,
        }
    }
}

rs_matter_utils::error_type!(
    /// The error of a packet that cannot be encoded or decoded.
    ///
    /// It is for the code of the headers and their encryption. The transport runner
    /// handles it: it logs the packet and drops it, and the exchanges go on.
    pub PacketError, PacketErrorCode
);

/// The errors of encoding and decoding a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PacketErrorCode {
    // The first two are in the order of `BufferErrorCode`, so that `From<BufferError>`
    // keeps their values, and compiles to nothing.
    /// The packet does not fit in its buffer.
    BufferTooSmall,
    /// The packet cannot be decoded: it is too short, or its header is not valid.
    Invalid,
    /// The packet cannot be encrypted or decrypted.
    Crypto,
}

impl From<BufferError> for PacketError {
    rs_matter_utils::__error_track_caller! {
        fn from(err: BufferError) -> Self {
            let code = match err.code() {
                BufferErrorCode::BufferTooSmall => PacketErrorCode::BufferTooSmall,
                BufferErrorCode::UnexpectedEof => PacketErrorCode::Invalid,
            };

            err.convert(code).into()
        }
    }
}

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `PacketError`.
impl From<PacketErrorCode> for ErrorCode {
    fn from(code: PacketErrorCode) -> Self {
        match code {
            PacketErrorCode::BufferTooSmall => ErrorCode::BufferTooSmall,
            PacketErrorCode::Invalid | PacketErrorCode::Crypto => ErrorCode::InvalidData,
        }
    }
}

/// Why a received message is not passed on to an exchange.
///
/// The transport acts on each of them differently, see `handle_rx_packet`. None of
/// them reaches an exchange.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum RxError {
    /// The message was received before.
    Duplicate,
    /// There is no session, or no group key, for the message.
    NoSession,
    /// The message does not belong to an exchange, and does not open one.
    NoExchange,
    /// The message opens a session, and there is no room for it.
    NoSpaceSessions,
    /// The message opens an exchange, and there is no room for it.
    NoSpaceExchanges,
    /// The message is not encrypted, and its protocol needs it to be.
    NotEncrypted,
    /// None of the group keys that fit the message could decrypt it.
    #[cfg(feature = "groups")]
    NotAuthenticated,
    /// The message cannot be decoded.
    Packet(PacketError),
    /// The processing of the message failed.
    Failed(TransportError),
}

impl From<TransportError> for RxError {
    fn from(err: TransportError) -> Self {
        Self::Failed(err)
    }
}

impl From<PacketError> for RxError {
    fn from(err: PacketError) -> Self {
        Self::Packet(err)
    }
}

impl From<CryptoError> for RxError {
    rs_matter_utils::__error_track_caller! {
        fn from(err: CryptoError) -> Self {
            Self::Failed(err.convert(TransportErrorCode::Crypto).into())
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    /// With other values, `From<BufferError>` is still correct, but takes more flash.
    #[test]
    fn buffer_codes_keep_their_values() {
        for (code, expected) in [
            (
                BufferErrorCode::BufferTooSmall,
                PacketErrorCode::BufferTooSmall,
            ),
            (BufferErrorCode::UnexpectedEof, PacketErrorCode::Invalid),
        ] {
            assert_eq!(PacketError::from(BufferError::new(code)).code(), expected);
            assert_eq!(code as u8, expected as u8, "{code:?}");
        }
    }

    #[test]
    fn is_peer_unresponsive_only_for_timeouts() {
        for (code, unresponsive) in [
            (TransportErrorCode::TxTimeout, true),
            (TransportErrorCode::RxTimeout, true),
            (TransportErrorCode::NoSession, false),
            (TransportErrorCode::NotFound, false),
        ] {
            assert_eq!(
                TransportError::new(code).is_peer_unresponsive(),
                unresponsive,
                "{code:?}"
            );
        }
    }
}
