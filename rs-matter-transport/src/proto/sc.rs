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

//! The message types of the Secure Channel protocol. The protocol itself is in
//! `rs-matter-sc`, which re-exports them.
//!
//! They are here because the transport itself sends and parses Secure Channel
//! messages: standalone acknowledgements, and the `Busy` and `CloseSession` status
//! reports. `SessionParameters` configures a session. A `rs-matter-sc-core` crate,
//! which the transport and `rs-matter-sc` would depend on, would contain only these.

use core::borrow::Borrow;

use num_derive::FromPrimitive;

use crate::error::{TransportError, TransportErrorCode};
use crate::exchange::MessageMeta;
use crate::tlv::{FromTLV, ToTLV};
use crate::utils::error::BufferError;
use crate::utils::storage::{ReadBuf, WriteBuf};

/* Secure Channel protocol ID as per the Matter Spec */
pub const PROTO_ID_SECURE_CHANNEL: u16 = 0x00;

#[derive(FromPrimitive, Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum OpCode {
    MsgCounterSyncReq = 0x00,
    MsgCounterSyncResp = 0x01,
    MRPStandAloneAck = 0x10,
    PBKDFParamRequest = 0x20,
    PBKDFParamResponse = 0x21,
    PASEPake1 = 0x22,
    PASEPake2 = 0x23,
    PASEPake3 = 0x24,
    CASESigma1 = 0x30,
    CASESigma2 = 0x31,
    CASESigma3 = 0x32,
    CASESigma2Resume = 0x33,
    StatusReport = 0x40,
    CheckIn = 0x50,
}

impl OpCode {
    pub fn meta(&self) -> MessageMeta {
        MessageMeta {
            proto_id: PROTO_ID_SECURE_CHANNEL,
            proto_opcode: *self as u8,
            // Check-In is a fire-and-forget notification sent without MRP, like
            // the standalone ack.
            reliable: !matches!(self, Self::MRPStandAloneAck | Self::CheckIn),
        }
    }

    pub fn is_tlv(&self) -> bool {
        !matches!(
            self,
            Self::MRPStandAloneAck
                | Self::StatusReport
                | Self::MsgCounterSyncReq
                | Self::MsgCounterSyncResp
                | Self::CheckIn
        )
    }
}

impl From<OpCode> for MessageMeta {
    fn from(op: OpCode) -> Self {
        op.meta()
    }
}

/// The statuses of the Secure Channel protocol that say a session was not established.
///
/// The value of each variant is its value on the wire.
#[derive(FromPrimitive, Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ScStatusErrorCode {
    /// The nodes have no root of trust in common.
    NoSharedTrustRoots = 1,
    /// The handshake failed for any other reason.
    InvalidParameter = 2,
    /// The node cannot run the handshake now. It can be tried again later.
    Busy = 4,
}

/// A status of the Secure Channel protocol, as sent in a status report.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ScStatusCode {
    /// The session is established.
    Success,
    /// The sender closes the session. Not a failure, and not an answer to a handshake.
    CloseSession,
    /// The session was not established.
    Error(ScStatusErrorCode),
}

impl ScStatusCode {
    /// The status in `report`, or `None` if it is of another protocol, or not known.
    pub fn from_report(report: &StatusReport<'_>) -> Option<Self> {
        if report.proto_id != PROTO_ID_SECURE_CHANNEL as u32 {
            return None;
        }

        match report.proto_code {
            0 => (report.general_code == GeneralCode::Success).then_some(Self::Success),
            3 => Some(Self::CloseSession),
            code => num::FromPrimitive::from_u16(code).map(Self::Error),
        }
    }

    /// The value of this status on the wire.
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Success => 0,
            Self::CloseSession => 3,
            Self::Error(e) => e as u16,
        }
    }

    pub fn reliable(&self) -> bool {
        // CloseSession and Busy are sent without the R flag raised
        !matches!(
            self,
            Self::CloseSession | Self::Error(ScStatusErrorCode::Busy)
        )
    }

    pub fn as_report<'a>(&self, payload: &'a [u8]) -> StatusReport<'a> {
        let general_code = match self {
            Self::Success | Self::CloseSession => GeneralCode::Success,
            Self::Error(ScStatusErrorCode::Busy) => GeneralCode::Busy,
            Self::Error(
                ScStatusErrorCode::InvalidParameter | ScStatusErrorCode::NoSharedTrustRoots,
            ) => GeneralCode::Failure,
        };

        StatusReport {
            general_code,
            proto_id: PROTO_ID_SECURE_CHANNEL as u32,
            proto_code: self.to_u16(),
            proto_data: payload,
        }
    }
}

impl From<ScStatusErrorCode> for ScStatusCode {
    fn from(e: ScStatusErrorCode) -> Self {
        Self::Error(e)
    }
}

pub fn sc_write(
    wb: &mut WriteBuf,
    status_code: ScStatusCode,
    payload: &[u8],
) -> Result<Option<MessageMeta>, BufferError> {
    status_code.as_report(payload).write(wb)?;

    Ok(Some(
        OpCode::StatusReport.meta().reliable(status_code.reliable()),
    ))
}

#[allow(dead_code)]
#[derive(FromPrimitive, PartialEq, Eq, Debug, Copy, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum GeneralCode {
    Success = 0,
    Failure = 1,
    BadPrecondition = 2,
    OutOfRange = 3,
    BadRequest = 4,
    Unsupported = 5,
    Unexpected = 6,
    ResourceExhausted = 7,
    Busy = 8,
    Timeout = 9,
    Continue = 10,
    Aborted = 11,
    InvalidArgument = 12,
    NotFound = 13,
    AlreadyExists = 14,
    PermissionDenied = 15,
    DataLoss = 16,
    MessageTooLarge = 17,
}

/// `SUPPORTED_TRANSPORTS` bit indicating TCP client support (Matter Core Spec 4.14.1.2).
pub const SUPPORTED_TRANSPORTS_TCP_CLIENT: u16 = 0x0002;

/// `SUPPORTED_TRANSPORTS` bit indicating TCP server support (Matter Core Spec 4.14.1.2).
pub const SUPPORTED_TRANSPORTS_TCP_SERVER: u16 = 0x0004;

/// The `MAX_TCP_MESSAGE_SIZE` of a peer that does not advertise one.
pub const DEFAULT_MAX_TCP_MESSAGE_SIZE: u32 = 64000;

/// Represents the session parameters
/// that might present in a "PBKDFParamRequest"/"PBKDFParamResponse" or "CASE-Sigma1"/"CASE-Sigma2" message
#[derive(Default, Clone, FromTLV, ToTLV, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[tlvargs(start = 1)]
pub struct SessionParameters {
    /// Session Idle Interval
    pub sii: Option<u32>,
    /// Session Active Interval
    pub sai: Option<u32>,
    /// Session Active Threshold
    pub sat: Option<u16>,
    /// Data Model Revision
    pub dm_revision: Option<u16>,
    /// Interaction Model Revision
    pub im_revision: Option<u16>,
    /// Specification Version
    pub spec_version: Option<u32>,
    /// Maximum number of paths per invoke
    pub max_paths_per_invoke: Option<u16>,
    /// Bitmap of supported transports beyond UDP/MRP (Tag 8)
    pub supported_transports: Option<u16>,
    /// The largest message, without its length field, the node receives over TCP (Tag 9)
    pub max_tcp_message_size: Option<u32>,
}

/// Represents a Status Report message, as per "Appendix D: Status Report Messages" of the Matter Spec.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct StatusReport<'a> {
    pub general_code: GeneralCode,
    pub proto_id: u32,
    pub proto_code: u16,
    pub proto_data: &'a [u8],
}

impl<'a> StatusReport<'a> {
    pub fn read<T>(pb: &'a mut ReadBuf<T>) -> Result<Self, TransportError>
    where
        T: Borrow<[u8]>,
    {
        // The caller has received the report over its exchange, and a report that is
        // too short is a message it cannot use
        let invalid = |e: BufferError| e.convert(TransportErrorCode::InvalidMessage);

        Ok(Self {
            general_code: num::FromPrimitive::from_u16(pb.le_u16().map_err(invalid)?)
                .ok_or(TransportErrorCode::InvalidMessage)?,
            proto_id: pb.le_u32().map_err(invalid)?,
            proto_code: pb.le_u16().map_err(invalid)?,
            proto_data: pb.as_slice(),
        })
    }

    pub fn write(&self, wb: &mut WriteBuf) -> Result<(), BufferError> {
        wb.le_u16(self.general_code as u16)?;
        wb.le_u32(self.proto_id)?;
        wb.le_u16(self.proto_code)?;
        wb.copy_from_slice(self.proto_data)?;

        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn status_is_read_back_from_its_report() {
        for (status, value) in [
            (ScStatusCode::Success, 0),
            (ScStatusErrorCode::NoSharedTrustRoots.into(), 1),
            (ScStatusErrorCode::InvalidParameter.into(), 2),
            (ScStatusCode::CloseSession, 3),
            (ScStatusErrorCode::Busy.into(), 4),
        ] {
            let report = status.as_report(&[]);

            assert_eq!(report.proto_code, value);
            assert_eq!(ScStatusCode::from_report(&report), Some(status));
        }
    }

    #[test]
    fn other_reports_have_no_status() {
        let success = ScStatusCode::Success.as_report(&[]);

        for report in [
            StatusReport {
                proto_id: 1,
                ..success.clone()
            },
            StatusReport {
                general_code: GeneralCode::Failure,
                ..success.clone()
            },
            StatusReport {
                general_code: GeneralCode::Failure,
                proto_code: 0xffff,
                ..success
            },
        ] {
            assert_eq!(ScStatusCode::from_report(&report), None, "{report:?}");
        }
    }
}
