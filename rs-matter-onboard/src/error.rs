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

//! The error of the commissioner.

use crate::cert::{CertError, CertErrorCode};
use crate::im::{ImClientError, ImClientErrorCode};
use crate::sc::{ScError, ScErrorCode};
use crate::tlv::TlvError;
use crate::transport::{TransportError, TransportErrorCode};

use rs_matter_dm_clusters::general_commissioning::CommissioningErrorEnum;
use rs_matter_dm_clusters::operational_credentials::NodeOperationalCertStatusEnum;

// Only for the bridge to the legacy `Error` below
use rs_matter_utils::error::ErrorCode;

rs_matter_utils::error_type!(
    /// The error of a commissioning.
    ///
    /// It says what failed. [`CommissionHooks::step`](crate::CommissionHooks::step) tells
    /// at which step.
    ///
    /// The errors of everything that a commissioning consists of convert into it, as each
    /// of them ends the commissioning, and the device is rolled back in one place.
    pub CommissionError, CommissionErrorCode
);

/// The errors of a commissioning.
//
// It takes two bytes, as several variants hold a code. Only a commissioner uses it, and
// what the device answered is worth showing to its user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CommissionErrorCode {
    /// The caller cancelled the commissioning.
    Cancelled,
    /// The PASE or the CASE session with the device could not be established. E.g.
    /// `NotAuthenticated`: the passcode is wrong. `StatusBusy`: another commissioner is
    /// at it.
    Session(ScErrorCode),
    /// A request to the device failed: it did not answer, it refused the request with an
    /// IM status, or its response is not valid.
    Request(ImClientErrorCode),
    /// The device refused to arm its fail-safe, or to complete the commissioning.
    Refused(CommissioningErrorEnum),
    /// The device refused its operational certificate. E.g. `TableFull`: it has no room
    /// for another fabric.
    NocRefused(NodeOperationalCertStatusEnum),
    /// The attestation of the device could not be verified.
    Attestation,
    /// The operational certificate of the device could not be issued. E.g.
    /// `InvalidSignature`: its CSR is not valid.
    Cert(CertErrorCode),
    /// The fabric of the commissioner does not exist.
    NoFabric,
    /// The buffer of the commissioner is too small for a certificate of its fabric.
    BufferTooSmall,
    /// The random numbers could not be generated.
    Crypto,
}

impl CommissionError {
    /// Whether the device stopped answering, see
    /// [`TransportError::is_peer_unresponsive`].
    pub fn is_peer_unresponsive(&self) -> bool {
        match self.code() {
            CommissionErrorCode::Session(ScErrorCode::Transport(code)) => {
                code.is_peer_unresponsive()
            }
            CommissionErrorCode::Request(code) => matches!(
                code,
                ImClientErrorCode::TransportTxTimeout | ImClientErrorCode::TransportRxTimeout
            ),
            _ => false,
        }
    }
}

impl From<ScErrorCode> for CommissionErrorCode {
    fn from(code: ScErrorCode) -> Self {
        Self::Session(code)
    }
}

rs_matter_utils::error_from!(ScError => CommissionError);

impl From<ImClientErrorCode> for CommissionErrorCode {
    fn from(code: ImClientErrorCode) -> Self {
        Self::Request(code)
    }
}

rs_matter_utils::error_from!(ImClientError => CommissionError);

impl From<TransportErrorCode> for CommissionErrorCode {
    fn from(code: TransportErrorCode) -> Self {
        Self::Request(code.into())
    }
}

rs_matter_utils::error_from!(
    /// It is about the exchange of a request. The sessions have a [`ScError`].
    TransportError => CommissionError
);

rs_matter_utils::error_from!(
    /// It is about the response of the device: the requests are written by the IM client,
    /// which returns an [`ImClientError`].
    TlvError => CommissionError, |err| {
        err.convert(CommissionErrorCode::Request(ImClientErrorCode::InvalidResponse))
            .into()
    }
);

impl From<CertErrorCode> for CommissionErrorCode {
    fn from(code: CertErrorCode) -> Self {
        Self::Cert(code)
    }
}

rs_matter_utils::error_from!(CertError => CommissionError);

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `CommissionError`.
impl From<CommissionErrorCode> for ErrorCode {
    fn from(code: CommissionErrorCode) -> Self {
        match code {
            CommissionErrorCode::Cancelled => ErrorCode::Cancelled,
            CommissionErrorCode::Session(code) => code.into(),
            CommissionErrorCode::Request(code) => code.into(),
            CommissionErrorCode::Refused(_)
            | CommissionErrorCode::NocRefused(_)
            | CommissionErrorCode::Attestation => ErrorCode::Failure,
            CommissionErrorCode::Cert(code) => code.into(),
            CommissionErrorCode::NoFabric => ErrorCode::NotFound,
            CommissionErrorCode::BufferTooSmall => ErrorCode::BufferTooSmall,
            CommissionErrorCode::Crypto => ErrorCode::InvalidData,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::im::ImStatusErrorCode;

    use super::*;

    #[test]
    fn is_peer_unresponsive_only_for_timeouts() {
        for (code, expected) in [
            (
                CommissionError::from(ScError::from(TransportError::new(
                    TransportErrorCode::RxTimeout,
                ))),
                true,
            ),
            (
                TransportError::new(TransportErrorCode::TxTimeout).into(),
                true,
            ),
            (
                TransportError::new(TransportErrorCode::RxTimeout).into(),
                true,
            ),
            (
                TransportError::new(TransportErrorCode::NoSession).into(),
                false,
            ),
            (ScError::new(ScErrorCode::StatusBusy).into(), false),
            (
                ImClientError::new(ImClientErrorCode::Status(ImStatusErrorCode::Timeout)).into(),
                false,
            ),
            (CommissionErrorCode::Cancelled.into(), false),
        ] {
            assert_eq!(code.is_peer_unresponsive(), expected, "{code:?}");
        }
    }
}
