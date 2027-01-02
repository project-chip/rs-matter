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

//! The error of a BDX transfer.

use crate::transport::{TransportError, TransportErrorCode};
use crate::utils::io;

// Only for the bridge to the legacy `Error` below
use crate::utils::error::ErrorCode;

use super::BdxStatusErrorCode;

rs_matter_utils::error_type!(
    /// The error of a BDX transfer.
    ///
    /// `TransportError` converts into it, as the transfer cannot go on without the
    /// exchange. `BufferError` does not: a message of the peer that is too short needs
    /// an answer, and one of this node that does not fit is a `Transport` error.
    pub BdxError, BdxErrorCode
);

/// The errors of a BDX transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum BdxErrorCode {
    /// The exchange failed.
    Transport(TransportErrorCode),
    /// The peer ended the transfer with this status. `Unknown` also stands for a status
    /// that is not one of BDX.
    ///
    /// As a status can also be one that this node sends (`Aborted`), there is no
    /// `From<BdxStatusErrorCode>`.
    Status(BdxStatusErrorCode),
    /// This node ended the transfer with this status: the peer broke the protocol, or
    /// the application cannot go on.
    Aborted(BdxStatusErrorCode),
    /// The buffer for the blocks is empty, or a block is larger than it.
    BufferTooSmall,
}

impl BdxError {
    /// Whether the peer stopped answering, see
    /// [`TransportError::is_peer_unresponsive`]. The transfer can then be resumed later.
    pub fn is_peer_unresponsive(&self) -> bool {
        matches!(self.code(), BdxErrorCode::Transport(code) if code.is_peer_unresponsive())
    }
}

impl From<TransportErrorCode> for BdxErrorCode {
    fn from(code: TransportErrorCode) -> Self {
        Self::Transport(code)
    }
}

rs_matter_utils::error_from!(TransportError => BdxError);

impl io::Error for BdxError {
    fn kind(&self) -> io::ErrorKind {
        io::ErrorKind::Other
    }
}

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `BdxError`.
impl From<BdxErrorCode> for ErrorCode {
    fn from(code: BdxErrorCode) -> Self {
        match code {
            BdxErrorCode::Transport(code) => code.into(),
            BdxErrorCode::Status(_) | BdxErrorCode::Aborted(_) => ErrorCode::Invalid,
            BdxErrorCode::BufferTooSmall => ErrorCode::BufferTooSmall,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn is_peer_unresponsive_only_for_timeouts() {
        for (code, expected) in [
            (BdxErrorCode::Transport(TransportErrorCode::RxTimeout), true),
            (
                BdxErrorCode::Transport(TransportErrorCode::NoSession),
                false,
            ),
            (
                BdxErrorCode::Status(BdxStatusErrorCode::ResponderBusy),
                false,
            ),
            (
                BdxErrorCode::Aborted(BdxStatusErrorCode::BadBlockCounter),
                false,
            ),
        ] {
            assert_eq!(
                BdxError::new(code).is_peer_unresponsive(),
                expected,
                "{code:?}"
            );
        }
    }
}
