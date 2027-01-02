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

use core::num::NonZeroU8;

use crate::tlv::{FromTLV, Nullable, TLVArray, TLVElement, TlvError, ToTLV};
use crate::ImError;
use crate::{EventFilter, NodeId};

use super::{AttrId, ClusterId, EndptId, EventPath, EventResp, GenericPath, ImStatusCode, Status};

pub use read::*;
pub use read_builder::*;
pub use subscribe::*;
pub use subscribe_builder::*;
pub use write::*;
pub use write_builder::*;

mod read;
mod read_builder;
mod subscribe;
mod subscribe_builder;
mod write;
mod write_builder;

/// A path to an attribute in the Interaction Model.
///
/// Corresponds to the `AttrPathIB` TLV structure in the Interaction Model.
#[derive(Default, Clone, Debug, PartialEq, Eq, Hash, FromTLV, ToTLV)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[tlvargs(datatype = "list")]
pub struct AttrPath {
    /// `EnableTagCompression` per Matter Core spec. When set
    /// to `true`, the spec defines a "tag compression scheme" whereby
    /// omitted fields in this `AttrPath` should be inherited from the
    /// previous `AttrPath` in the same list (rather than treated as
    /// wildcards).
    ///
    /// **rs-matter parses this bit but does not act on it.**
    /// Omitted fields are always treated as wildcards regardless of value.
    ///
    /// This matches the de-facto behaviour of every other Matter
    /// implementation in the wild:
    ///   - chip's `AttributePathIB::Parser::ParsePath` reads the bit
    ///     and ignores its semantics, treating omitted = wildcard.
    ///   - matter.js explicitly leaves it unimplemented with a TODO
    ///     comment "or likely remove it".
    ///   - per <https://github.com/project-chip/connectedhomeip/issues/29359>,
    ///     neither chip-tool nor Google's controllers handle
    ///     tag-compressed reports either, and the spec feature is
    ///     widely expected to be removed rather than implemented.
    ///
    /// If/when that landscape changes, real inheritance semantics
    /// would slot into `PathExpanderIterator` in the `im::expand` module.
    pub tag_compression: Option<bool>,
    pub node: Option<NodeId>,
    pub endpoint: Option<EndptId>,
    pub cluster: Option<ClusterId>,
    pub attr: Option<AttrId>,
    pub list_index: Option<Nullable<u16>>,
}

/// Tags corresponding to the fields in the `AttributePathIB` TLV
/// structure (Matter Core spec). `AttrPath` is encoded as a
/// TLV *list* with positional context tags 0..5. Used by callers that
/// need to perform low-level TLV serde on `AttrPath` data.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum AttrPathTag {
    TagCompression = 0,
    Node = 1,
    Endpoint = 2,
    Cluster = 3,
    Attribute = 4,
    ListIndex = 5,
}

impl AttrPath {
    /// Create a new `AttrPath` from the provided `GenericPath`,
    /// filling all fields which are not provided with their default values.
    pub const fn from_gp(path: &GenericPath) -> Self {
        Self {
            endpoint: path.endpoint,
            cluster: path.cluster,
            attr: path.leaf,
            tag_compression: None,
            node: None,
            list_index: None,
        }
    }

    /// Convert this `AttrPath` to a `GenericPath`.
    pub const fn to_gp(&self) -> GenericPath {
        GenericPath::new(self.endpoint, self.cluster, self.attr)
    }

    /// Return true, if the path is wildcard
    pub const fn is_wildcard(&self) -> bool {
        self.endpoint.is_none() || self.cluster.is_none() || self.attr.is_none()
    }
}

/// A status response for an attribute in the Interaction Model.
///
/// Corresponds to the `AttrStatusIB` TLV structure in the Interaction Model.
#[derive(Debug, Clone, PartialEq, Eq, Hash, FromTLV, ToTLV)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AttrStatus {
    /// The path to the attribute.
    pub path: AttrPath,
    /// The status of the attribute operation.
    pub status: Status,
}

impl AttrStatus {
    /// Create a new `AttrStatus` with the given path, status code, and optional cluster status.
    pub const fn new(
        path: AttrPath,
        status: ImStatusCode,
        cluster_status: Option<NonZeroU8>,
    ) -> Self {
        Self {
            path,
            status: Status::new(status, cluster_status),
        }
    }

    /// Create a new `AttrStatus` from a `GenericPath`, status code, and optional cluster status.
    ///
    /// ATTENTION: the actual reply `AttrPath` will be filled with the `GenericPath` values,
    /// however these are not necessarily expressing the full path of the incoming data as `AttrPath` does.
    ///
    /// Hence, this method is primarily useful for unit tests.
    pub const fn from_gp(
        path: &GenericPath,
        status: ImStatusCode,
        cluster_status: Option<NonZeroU8>,
    ) -> Self {
        Self::new(AttrPath::from_gp(path), status, cluster_status)
    }
}

/// A data response for an attribute in the Interaction Model.
///
/// Corresponds to the `AttrDataIB` TLV structure in the Interaction Model.
#[derive(Debug, Clone, PartialEq, FromTLV, ToTLV)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[tlvargs(lifetime = "'a")]
pub struct AttrData<'a> {
    /// The cluster dataver
    pub data_ver: Option<u32>,
    /// The path to the attribute.
    pub path: AttrPath,
    /// The data for the attribute, represented as a TLV element.
    pub data: TLVElement<'a>,
}

impl<'a> AttrData<'a> {
    /// Create a new `AttrData` with the given data version, path, and data.
    pub const fn new(data_ver: Option<u32>, path: AttrPath, data: TLVElement<'a>) -> Self {
        Self {
            data_ver,
            path,
            data,
        }
    }
}

/// Tags corresponding to the fields in the `AttrDataIB` TLV structure.
///
/// Used when there is a need to perform low-level TLV serde on
/// 1AttrDataIB` structures.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum AttrDataTag {
    DataVer = 0,
    Path = 1,
    Data = 2,
}

/// Attribute Response
///
/// Corresponds to the `AttributeReportIB` TLV structure in the Interaction Model.
#[derive(Clone, FromTLV, ToTLV, PartialEq, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[tlvargs(lifetime = "'a")]
pub enum AttrResp<'a> {
    Status(AttrStatus),
    Data(AttrData<'a>),
}

impl<'a> From<AttrData<'a>> for AttrResp<'a> {
    fn from(value: AttrData<'a>) -> Self {
        Self::Data(value)
    }
}

impl From<AttrStatus> for AttrResp<'_> {
    fn from(value: AttrStatus) -> Self {
        Self::Status(value)
    }
}

/// Tags corresponding to the fields in the `AttributeReportIB` TLV structure.
///
/// Used when there is a need to perform low-level TLV serde on
/// `AttributeReportIB` structures.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum AttrRespTag {
    Status = 0,
    Data = 1,
}

/// Cluster Path
///
/// Corresponds to the `ClusterPathIB` TLV structure in the Interaction Model.
#[derive(Default, Debug, Clone, PartialEq, Eq, Hash, FromTLV, ToTLV)]
#[tlvargs(datatype = "list")]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ClusterPath {
    pub node: Option<u64>,
    pub endpoint: EndptId,
    pub cluster: ClusterId,
}

/// Data Version Filter
///
/// Corresponds to the `DataVersionFilterIB` TLV structure in the Interaction Model.
#[derive(Default, Debug, Clone, PartialEq, Eq, Hash, FromTLV, ToTLV)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct DataVersionFilter {
    pub path: ClusterPath,
    pub data_ver: u32,
}

/// A wrapper enum for `ReadReq` and `SubscribeReq` that allows downstream code to
/// treat the two in a unified manner with regards to `OpCode::ReportDataResp` type responses.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ReportDataReq<'a> {
    Read(&'a ReadReq<'a>),
    Subscribe(&'a SubscribeReq<'a>),
    SubscribeReport(&'a SubscribeReq<'a>),
}

impl<'a> ReportDataReq<'a> {
    pub fn attr_requests(&self) -> Result<Option<TLVArray<'a, AttrPath>>, TlvError> {
        match self {
            Self::Read(req) => req.attr_requests(),
            Self::Subscribe(req) | Self::SubscribeReport(req) => req.attr_requests(),
        }
    }

    pub fn event_requests(&self) -> Result<Option<TLVArray<'a, EventPath>>, TlvError> {
        match self {
            Self::Read(req) => req.event_requests(),
            Self::Subscribe(req) | Self::SubscribeReport(req) => req.event_requests(),
        }
    }

    pub fn dataver_filters(&self) -> Result<Option<TLVArray<'_, DataVersionFilter>>, TlvError> {
        match self {
            Self::Read(req) => req.dataver_filters(),
            Self::Subscribe(req) => req.dataver_filters(),
            Self::SubscribeReport(_) => Ok(None),
        }
    }

    pub fn event_filters(&self) -> Result<Option<TLVArray<'_, EventFilter>>, TlvError> {
        match self {
            Self::Read(req) => req.event_filters(),
            Self::Subscribe(req) | Self::SubscribeReport(req) => req.event_filters(),
        }
    }

    pub fn fabric_filtered(&self) -> Result<bool, TlvError> {
        match self {
            Self::Read(req) => req.fabric_filtered(),
            Self::Subscribe(req) | Self::SubscribeReport(req) => req.fabric_filtered(),
        }
    }
}

/// Report Data Message
///
/// Corresponds to the `ReportDataMessage` TLV structure in the Interaction Model.
#[derive(FromTLV, ToTLV, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[tlvargs(lifetime = "'a")]
pub struct ReportDataResp<'a> {
    pub subscription_id: Option<u32>,
    pub attr_reports: Option<TLVArray<'a, AttrResp<'a>>>,
    pub event_reports: Option<TLVArray<'a, EventResp<'a>>>,
    pub more_chunks: Option<bool>,
    pub suppress_response: Option<bool>,
    /// `interactionModelRevision` (TLV context tag `0xFF`). Mandatory in
    /// every IM message we send; modelled as `Option<u8>` so we tolerate
    /// peers that omit it (the C++ SDK is tolerant in practice).
    #[tagval(crate::IM_REVISION_TAG)]
    pub interaction_model_revision: Option<u8>,
}

impl<'a> ReportDataResp<'a> {
    /// Iterate the entries in `attr_reports` whose path matches the
    /// given `(cluster, attr)` pair, in `(endpoint, result)` form.
    ///
    /// - **`Ok(T)`** — `AttrResp::Data` entry; the embedded `data` is
    ///   decoded via `FromTLV` into `T`.
    /// - **`Err(_)`** — `AttrResp::Status` entry; the status becomes an
    ///   [`ImErrorCode::Status`](crate::ImErrorCode::Status), or one of
    ///   `ImErrorCode::ClusterSpecific..`, as in [`Status::result`]. This
    ///   catches access-check failures (`UnsupportedAccess`, …) and
    ///   `Unsupported{Endpoint,Cluster,Attribute}` uniformly — the peer echoes
    ///   the requested path on status, so the filter still matches those entries.
    /// - Entries with non-matching cluster/attr are silently skipped.
    /// - Entries with an absent endpoint in the path are skipped
    ///   (would indicate a malformed report).
    ///
    /// Wildcard reads (path missing endpoint, cluster, or attr in the
    /// request) legally produce multiple matching reports — the
    /// iterator yields one per expanded path, in wire order.
    pub fn attrs<T>(
        &self,
        cluster: ClusterId,
        attr: AttrId,
    ) -> impl Iterator<Item = (EndptId, Result<T, ImError>)> + use<'_, 'a, T>
    where
        T: FromTLV<'a> + 'a,
    {
        self.attr_reports
            .as_ref()
            .into_iter()
            .flat_map(|arr| arr.iter())
            .filter_map(move |resp| filter_attr_resp::<T>(resp.ok()?, cluster, attr))
    }
}

/// Helper for [`ReportDataResp::attrs`] — extracts `(endpoint,
/// Result<T, ImError>)` from a single `AttrResp` if it matches the
/// requested `(cluster, attr)` filter.
fn filter_attr_resp<'a, T>(
    resp: AttrResp<'a>,
    cluster: ClusterId,
    attr: AttrId,
) -> Option<(EndptId, Result<T, ImError>)>
where
    T: FromTLV<'a>,
{
    match resp {
        AttrResp::Data(data) => {
            if data.path.cluster != Some(cluster) || data.path.attr != Some(attr) {
                return None;
            }
            let endpoint = data.path.endpoint?;
            Some((endpoint, T::from_tlv(&data.data).map_err(ImError::from)))
        }
        AttrResp::Status(s) => {
            if s.path.cluster != Some(cluster) || s.path.attr != Some(attr) {
                return None;
            }
            let endpoint = s.path.endpoint?;
            Some((endpoint, Err(ImError::for_status(s.status))))
        }
    }
}

/// Tags corresponding to the fields in the `ReportDataMessage` TLV structure.
///
/// Used when there is a need to perform low-level TLV serde on
/// `ReportDataMessage` structures.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum ReportDataRespTag {
    SubscriptionId = 0,
    AttributeReports = 1,
    EventReports = 2,
    MoreChunkedMsgs = 3,
    SupressResponse = 4,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use core::num::NonZeroU8;

    use crate::tlv::{FromTLV, TLVElement, TLVTag, TLVWrite, TlvErrorCode, ToTLV};
    use crate::utils::storage::WriteBuf;
    use crate::{ImErrorCode, ImStatusErrorCode};
    use crate::{ImStatusCode, IM_REVISION};

    use super::{
        AttrData, AttrPath, AttrResp, AttrStatus, GenericPath, ReportDataResp, ReportDataRespTag,
    };

    fn attr_path(endpoint: u16, cluster: u32, attr: u32) -> AttrPath {
        AttrPath {
            endpoint: Some(endpoint),
            cluster: Some(cluster),
            attr: Some(attr),
            ..Default::default()
        }
    }

    #[test]
    fn attr_path_generic_path_conversions_and_wildcards() {
        let gp = GenericPath::new(Some(1), Some(6), Some(0));
        let path = AttrPath::from_gp(&gp);
        assert_eq!(path, attr_path(1, 6, 0));
        assert_eq!(path.to_gp(), gp);
        assert!(!path.is_wildcard());

        assert!(AttrPath::from_gp(&GenericPath::new(None, Some(6), Some(0))).is_wildcard());
        assert!(AttrPath::from_gp(&GenericPath::new(Some(1), None, Some(0))).is_wildcard());
        assert!(AttrPath::from_gp(&GenericPath::new(Some(1), Some(6), None)).is_wildcard());
        assert!(AttrPath::default().is_wildcard());

        // Node and list index play no part in wildcard-ness
        let with_extras = AttrPath {
            node: Some(9),
            list_index: Some(crate::tlv::Nullable::none()),
            ..attr_path(1, 6, 0)
        };
        assert!(!with_extras.is_wildcard());
        assert_eq!(with_extras.to_gp(), gp);
    }

    #[test]
    fn attr_resp_data_and_status_round_trip() {
        let mut buf = [0; 64];
        let mut wb = WriteBuf::new(&mut buf);

        let status = AttrResp::from(AttrStatus::new(
            attr_path(1, 6, 0),
            ImStatusErrorCode::UnsupportedAttribute.into(),
            NonZeroU8::new(2),
        ));
        status.to_tlv(&TLVTag::Anonymous, &mut wb).unwrap();
        assert_eq!(
            wb.as_slice(),
            &[
                0x15, // AttributeReportIB
                0x35, 0, // Status
                0x37, 0, 0x24, 2, 1, 0x24, 3, 6, 0x24, 4, 0, 0x18, // Path list
                0x35, 1, 0x24, 0, 0x86, 0x24, 1, 2, 0x18, // StatusIB
                0x18, 0x18,
            ]
        );
        assert_eq!(
            AttrResp::from_tlv(&TLVElement::new(wb.as_slice())).unwrap(),
            status
        );

        // The same via `from_gp` and without a cluster status
        let status = AttrResp::Status(AttrStatus::from_gp(
            &GenericPath::new(Some(1), Some(6), Some(0)),
            ImStatusCode::Success,
            None,
        ));
        wb.reset();
        status.to_tlv(&TLVTag::Anonymous, &mut wb).unwrap();
        let decoded = AttrResp::from_tlv(&TLVElement::new(wb.as_slice())).unwrap();
        assert_eq!(decoded, status);

        let value = [0x24, 2, 42];
        let data = AttrResp::from(AttrData::new(
            Some(3),
            attr_path(1, 6, 0),
            TLVElement::new(&value),
        ));
        wb.reset();
        data.to_tlv(&TLVTag::Anonymous, &mut wb).unwrap();
        assert_eq!(
            wb.as_slice(),
            &[
                0x15, // AttributeReportIB
                0x35, 1, // Data
                0x24, 0, 3, // DataVersion
                0x37, 1, 0x24, 2, 1, 0x24, 3, 6, 0x24, 4, 0, 0x18, // Path list
                0x24, 2, 42, // Data
                0x18, 0x18,
            ]
        );
        let decoded = AttrResp::from_tlv(&TLVElement::new(wb.as_slice())).unwrap();
        let AttrResp::Data(decoded) = decoded else {
            panic!("expected a data report");
        };
        assert_eq!(decoded.data_ver, Some(3));
        assert_eq!(decoded.path, attr_path(1, 6, 0));
        assert_eq!(decoded.data.u8().unwrap(), 42);
        assert_eq!(decoded.data.tag().unwrap(), TLVTag::Context(2));
    }

    /// Writes the `AttributeReportIB` entries used by the report tests; each one is an
    /// anonymous element of the `AttributeReports` array.
    fn write_reports(wb: &mut WriteBuf<'_>) {
        let value = [0x24, 2, 7];
        AttrResp::from(AttrData::new(
            None,
            attr_path(1, 6, 0),
            TLVElement::new(&value),
        ))
        .to_tlv(&TLVTag::Anonymous, &mut *wb)
        .unwrap();
        AttrResp::from(AttrStatus::new(
            attr_path(2, 6, 0),
            ImStatusErrorCode::UnsupportedAccess.into(),
            None,
        ))
        .to_tlv(&TLVTag::Anonymous, &mut *wb)
        .unwrap();
        AttrResp::from(AttrStatus::new(
            attr_path(3, 6, 0),
            ImStatusErrorCode::Failure.into(),
            NonZeroU8::new(2),
        ))
        .to_tlv(&TLVTag::Anonymous, &mut *wb)
        .unwrap();
        // Different attribute: filtered out
        AttrResp::from(AttrData::new(
            None,
            attr_path(1, 6, 1),
            TLVElement::new(&value),
        ))
        .to_tlv(&TLVTag::Anonymous, &mut *wb)
        .unwrap();
        // No endpoint: filtered out
        AttrResp::from(AttrData::new(
            None,
            AttrPath {
                cluster: Some(6),
                attr: Some(0),
                ..Default::default()
            },
            TLVElement::new(&value),
        ))
        .to_tlv(&TLVTag::Anonymous, &mut *wb)
        .unwrap();
    }

    #[test]
    fn report_data_resp_round_trips_and_filters_attrs() {
        let mut buf = [0; 256];
        let mut wb = WriteBuf::new(&mut buf);

        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.u32(
            &TLVTag::Context(ReportDataRespTag::SubscriptionId as u8),
            0x1234,
        )
        .unwrap();
        wb.start_array(&TLVTag::Context(ReportDataRespTag::AttributeReports as u8))
            .unwrap();
        write_reports(&mut wb);
        wb.end_container().unwrap();
        wb.bool(
            &TLVTag::Context(ReportDataRespTag::MoreChunkedMsgs as u8),
            true,
        )
        .unwrap();
        wb.bool(
            &TLVTag::Context(ReportDataRespTag::SupressResponse as u8),
            true,
        )
        .unwrap();
        wb.u8(&TLVTag::Context(0xFF), IM_REVISION).unwrap();
        wb.end_container().unwrap();

        let resp = ReportDataResp::from_tlv(&TLVElement::new(wb.as_slice())).unwrap();
        assert_eq!(resp.subscription_id, Some(0x1234));
        assert_eq!(resp.attr_reports.as_ref().unwrap().iter().count(), 5);
        assert!(resp.event_reports.is_none());
        assert_eq!(resp.more_chunks, Some(true));
        assert_eq!(resp.suppress_response, Some(true));
        assert_eq!(resp.interaction_model_revision, Some(IM_REVISION));

        let mut attrs = resp.attrs::<u8>(6, 0);
        let (endpoint, value) = attrs.next().unwrap();
        assert_eq!(endpoint, 1);
        assert_eq!(value.unwrap(), 7);
        let (endpoint, value) = attrs.next().unwrap();
        assert_eq!(endpoint, 2);
        assert_eq!(
            value.unwrap_err().code(),
            ImErrorCode::Status(ImStatusErrorCode::UnsupportedAccess)
        );
        let (endpoint, value) = attrs.next().unwrap();
        assert_eq!(endpoint, 3);
        assert_eq!(value.unwrap_err().code(), ImErrorCode::ClusterSpecific02);
        assert!(attrs.next().is_none());
        drop(attrs);

        // Re-encoding the decoded message reproduces the original bytes
        let mut buf2 = [0; 256];
        let mut wb2 = WriteBuf::new(&mut buf2);
        resp.to_tlv(&TLVTag::Anonymous, &mut wb2).unwrap();
        assert_eq!(wb2.as_slice(), wb.as_slice());

        // A message without the optional fields
        wb.reset();
        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.u8(&TLVTag::Context(0xFF), IM_REVISION).unwrap();
        wb.end_container().unwrap();
        let resp = ReportDataResp::from_tlv(&TLVElement::new(wb.as_slice())).unwrap();
        assert_eq!(resp.subscription_id, None);
        assert!(resp.attr_reports.is_none());
        assert_eq!(resp.more_chunks, None);
        assert_eq!(resp.attrs::<u8>(6, 0).count(), 0);
    }

    #[test]
    fn report_chunking_rewinds_partial_attr_resp() {
        // Room for the array end, `MoreChunkedMessages`, the revision and the message end
        const TRAILER: usize = 1 + 2 + 3 + 1;

        let mut buf = [0; 96];
        let buf_len = buf.len();
        let mut wb = WriteBuf::new(&mut buf);
        wb.shrink(TRAILER).unwrap();

        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.start_array(&TLVTag::Context(ReportDataRespTag::AttributeReports as u8))
            .unwrap();

        // Write reports until one does not fit; the derived `ToTLV` unwinds the
        // partial element so the tail is back where the last complete report ended
        let mut written = 0u8;
        loop {
            let tail = wb.get_tail();
            let value = [0x24, 2, written];
            let resp = AttrResp::from(AttrData::new(
                None,
                attr_path(1, 6, written as _),
                TLVElement::new(&value),
            ));

            match resp.to_tlv(&TLVTag::Anonymous, &mut wb) {
                Ok(()) => written += 1,
                Err(e) => {
                    assert_eq!(e.code(), TlvErrorCode::NoSpace);
                    assert_eq!(wb.get_tail(), tail);
                    break;
                }
            }
        }
        assert!(written > 0);

        wb.expand(TRAILER).unwrap();
        wb.end_container().unwrap();
        wb.bool(
            &TLVTag::Context(ReportDataRespTag::MoreChunkedMsgs as u8),
            true,
        )
        .unwrap();
        wb.u8(&TLVTag::Context(0xFF), IM_REVISION).unwrap();
        wb.end_container().unwrap();
        assert!(wb.as_slice().len() <= buf_len);

        let resp = ReportDataResp::from_tlv(&TLVElement::new(wb.as_slice())).unwrap();
        assert_eq!(resp.more_chunks, Some(true));
        assert!(resp
            .attr_reports
            .as_ref()
            .unwrap()
            .iter()
            .map(|r| match r.unwrap() {
                AttrResp::Data(d) => (d.path.attr.unwrap(), d.data.u8().unwrap()),
                AttrResp::Status(_) => panic!("unexpected status"),
            })
            .eq((0..written).map(|i| (i as u32, i))));
    }
}
