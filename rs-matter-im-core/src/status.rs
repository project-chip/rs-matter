/*
 *
 *    Copyright (c) 2025-2027 Project CHIP Authors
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

//! This module defines the `Status` and `StatusResp` structures used in the Interaction Model.

use core::num::NonZeroU8;

use crate::tlv::{FromTLV, TagType, TlvError, ToTLV};
use crate::utils::storage::WriteBuf;

use super::{ImStatusCode, ImStatusErrorCode, IM_REVISION};

/// An IM status structure that contains an `ImStatusCode` and an optional cluster status code.
///
/// Corresponds to the `StatusIB` block in the Matter Interaction Model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, FromTLV, ToTLV)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Status {
    /// The status code of the IM operation.
    pub status: ImStatusCode,
    /// An optional cluster status code, which is used for cluster-specific status codes.
    ///
    /// `NonZeroU8` because the spec defines `ClusterStatus` as a one-byte
    /// `status` value, reserves `0x00` for the global `SUCCESS` code, and
    /// places cluster-scoped codes in `0x02..=0x10`.
    pub cluster_status: Option<NonZeroU8>,
}

impl Status {
    /// Create a new `Status` instance with the given `ImStatusCode` and an optional cluster status code.
    pub const fn new(status: ImStatusCode, cluster_status: Option<NonZeroU8>) -> Status {
        Status {
            status,
            cluster_status,
        }
    }
}

impl From<ImStatusCode> for Status {
    fn from(status: ImStatusCode) -> Self {
        Self::new(status, None)
    }
}

impl From<ImStatusErrorCode> for Status {
    fn from(status: ImStatusErrorCode) -> Self {
        Self::new(ImStatusCode::Error(status), None)
    }
}

/// An IM status response structure used for sending/receiving status responses in the Interaction Model.
///
/// Corresponds to the `StatusResponseMessage` struct in the Matter Interaction Model.
#[derive(Debug, Clone, PartialEq, Eq, Hash, FromTLV, ToTLV)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct StatusResp {
    pub status: ImStatusCode,
    /// `interactionModelRevision` — mandatory in every IM message we send;
    /// modelled as `Option<u8>` so we tolerate peers that omit it (the C++
    /// SDK is tolerant in practice).
    #[tagval(crate::IM_REVISION_TAG)]
    pub interaction_model_revision: Option<u8>,
}

// Custom `Default` (rather than derived) so the trailing
// `interaction_model_revision` defaults to `Some(IM_REVISION)` instead of
// `None` — that way struct-literal fallbacks like
// `StatusResp { status, ..Default::default() }` produce a spec-compliant
// on-the-wire response without each caller setting it.
impl Default for StatusResp {
    fn default() -> Self {
        Self {
            status: ImStatusCode::Success,
            interaction_model_revision: Some(IM_REVISION),
        }
    }
}

impl StatusResp {
    pub fn write(wb: &mut WriteBuf, status: ImStatusCode) -> Result<(), TlvError> {
        Self {
            status,
            ..Default::default()
        }
        .to_tlv(&TagType::Anonymous, &mut *wb)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use core::num::NonZeroU8;

    use crate::tlv::{FromTLV, TLVElement, TLVTag, TLVWrite, ToTLV};
    use crate::utils::storage::WriteBuf;
    use crate::ImStatusErrorCode;

    use super::{ImStatusCode, Status, StatusResp, IM_REVISION};

    #[test]
    fn status_resp_write_and_round_trip() {
        let mut buf = [0; 16];
        let mut wb = WriteBuf::new(&mut buf);

        StatusResp::write(&mut wb, ImStatusErrorCode::Busy.into()).unwrap();
        assert_eq!(
            wb.as_slice(),
            &[0x15, 0x24, 0, 0x9C, 0x24, 0xFF, IM_REVISION, 0x18]
        );
        assert_eq!(
            StatusResp::from_tlv(&TLVElement::new(wb.as_slice())).unwrap(),
            StatusResp {
                status: ImStatusErrorCode::Busy.into(),
                ..Default::default()
            }
        );

        // A peer that omits the revision still decodes
        wb.reset();
        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.u16(&TLVTag::Context(0), ImStatusCode::Success.to_u8() as u16)
            .unwrap();
        wb.end_container().unwrap();
        let resp = StatusResp::from_tlv(&TLVElement::new(wb.as_slice())).unwrap();
        assert_eq!(resp.status, ImStatusCode::Success);
        assert_eq!(resp.interaction_model_revision, None);

        // `Status` with and without a cluster status
        for status in [
            Status::new(ImStatusErrorCode::Failure.into(), NonZeroU8::new(0x10)),
            Status::new(ImStatusCode::Success, None),
        ] {
            wb.reset();
            status.to_tlv(&TLVTag::Context(1), &mut wb).unwrap();
            assert_eq!(
                Status::from_tlv(&TLVElement::new(wb.as_slice())).unwrap(),
                status
            );
        }
    }
}
