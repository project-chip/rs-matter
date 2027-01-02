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

use crate::error::{TransportError, TransportErrorCode};
use crate::im::{ImError, ImErrorCode};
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
    /// The exchange failed. The peer may have processed the request nevertheless.
    Transport(TransportErrorCode),
    /// The peer answered with a status, or its response is invalid.
    Im(ImErrorCode),
}

impl From<TransportErrorCode> for ImClientErrorCode {
    fn from(code: TransportErrorCode) -> Self {
        Self::Transport(code)
    }
}

rs_matter_utils::error_from!(TransportError => ImClientError);

impl From<ImErrorCode> for ImClientErrorCode {
    fn from(code: ImErrorCode) -> Self {
        Self::Im(code)
    }
}

rs_matter_utils::error_from!(ImError => ImClientError);

rs_matter_utils::error_from!(
    /// `NoSpace` is about the request being built, every other code about the response.
    TlvError => ImClientError, |err| {
        let code = match err.code() {
            TlvErrorCode::NoSpace => TransportErrorCode::BufferTooSmall.into(),
            _ => ImErrorCode::InvalidResponse.into(),
        };

        err.convert::<ImClientErrorCode>(code).into()
    }
);

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `ImClientError`.
impl From<ImClientErrorCode> for ErrorCode {
    fn from(code: ImClientErrorCode) -> Self {
        match code {
            ImClientErrorCode::Transport(code) => code.into(),
            ImClientErrorCode::Im(code) => code.into(),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::im::ImStatusErrorCode;

    use super::*;

    #[test]
    fn status_of_the_peer_is_kept() {
        // `PathsExhausted` has no legacy code
        let code = ImErrorCode::Status(ImStatusErrorCode::PathsExhausted);

        assert_eq!(
            ImClientError::from(ImError::new(code)).code(),
            ImClientErrorCode::Im(code)
        );
    }

    #[test]
    fn tlv_error_is_about_the_request_or_the_response() {
        for (code, expected) in [
            (
                TlvErrorCode::NoSpace,
                ImClientErrorCode::Transport(TransportErrorCode::BufferTooSmall),
            ),
            (
                TlvErrorCode::TypeMismatch,
                ImClientErrorCode::Im(ImErrorCode::InvalidResponse),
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
