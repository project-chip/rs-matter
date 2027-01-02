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

use core::fmt::Write;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use cfg_if::cfg_if;

use domain::base::name::{Label, ToLabelIter};

use crate::basic_info::BasicInfoConfig;
use crate::icd::{IcdAdvertisement, IcdOperatingMode};
use crate::mrp;
use crate::network::NetworkError;
use crate::pairing::qr::QrPayload;
use crate::session::PeerMrpParams;
use crate::tlv::EitherIter;
use crate::utils::storage::{String, Vec, WriteBuf};
use crate::utils::write_split;
use crate::TransportHost;

use super::{MatterLocalService, MatterRemoteService};

#[cfg(feature = "astro-dnssd")]
pub mod astro;
#[cfg(feature = "zbus")]
pub mod avahi;
pub mod builtin;
#[cfg(feature = "zbus")]
pub mod resolve;
#[cfg(feature = "zeroconf")]
pub mod zeroconf;

/// The standard mDNS IPv6 broadcast address
pub const MDNS_IPV6_BROADCAST_ADDR: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);

/// The standard mDNS IPv4 broadcast address
pub const MDNS_IPV4_BROADCAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// The standard mDNS port
pub const MDNS_PORT: u16 = 5353;

/// A default bind address for mDNS sockets. Binds to all available interfaces
pub const MDNS_SOCKET_DEFAULT_BIND_ADDR: SocketAddr =
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MDNS_PORT, 0, 0));

use super::tcp::TcpCapability;

/// Wait until the D-Bus service which `owner_changed` follows has (re)started.
#[cfg(feature = "zbus")]
async fn wait_daemon_restarted(owner_changed: &mut zbus::proxy::OwnerChangedStream<'_>) {
    use futures_lite::StreamExt;

    loop {
        match owner_changed.next().await {
            Some(Some(_)) => break,
            // Gone, but not back yet
            Some(None) => (),
            // The D-Bus connection is closed
            None => core::future::pending().await,
        }
    }
}

impl MatterLocalService {
    /// Build a full mDNS service description for this Matter service, including
    /// the service name, type, protocol, port, subtypes, and TXT records.
    ///
    /// Pulls everything it needs (device details, port, ICD operating mode) from
    /// `node`, so callers don't have to keep their argument lists in sync as
    /// the advertised record grows.
    #[allow(clippy::type_complexity)]
    pub fn service<'a>(
        &self,
        node: &dyn TransportHost,
        buf: &'a mut [u8],
    ) -> Result<
        (
            MdnsLocalService<
                'a,
                impl Iterator<Item = &'a str> + Clone,
                impl Iterator<Item = (&'a str, &'a str)> + Clone,
            >,
            &'a mut [u8],
        ),
        NetworkError,
    > {
        local_service_internal(
            self,
            node.dev_det(),
            node.port(),
            node.icd_advertisement(),
            node.transport().tcp_capability(),
            buf,
        )
    }
}

/// The implementation behind [`MatterLocalService::service`], taking the advertised inputs
/// explicitly.
#[allow(clippy::type_complexity)]
fn local_service_internal<'a>(
    this: &MatterLocalService,
    dev_det: &BasicInfoConfig<'_>,
    matter_port: u16,
    icd: Option<IcdAdvertisement>,
    tcp_capability: TcpCapability,
    buf: &'a mut [u8],
) -> Result<
    (
        MdnsLocalService<
            'a,
            impl Iterator<Item = &'a str> + Clone,
            impl Iterator<Item = (&'a str, &'a str)> + Clone,
        >,
        &'a mut [u8],
    ),
    NetworkError,
> {
    let sai = dev_det.sai;
    let sii = mrp::advertised_sii(dev_det, icd);
    let sat = icd.map(|icd| icd.active_threshold_ms as u32);

    // The `ICD` key is advertised only by Long-Idle-Time-capable devices: "0"
    // while operating as SIT, "1" as LIT. A non-ICD device omits it (empty
    // value, dropped by the filters below).
    let txt_icd = match icd.and_then(|icd| icd.operating_mode) {
        Some(IcdOperatingMode::Lit) => "1",
        Some(IcdOperatingMode::Sit) => "0",
        None => "",
    };

    match this {
        MatterLocalService::Commissioned {
            compressed_fabric_id,
            node_id,
        } => {
            let mut wb = WriteBuf::new(buf);

            let (name, mut wb) =
                write_split!(wb, "{:016X}-{:016X}", compressed_fabric_id, node_id)?;

            // Operational fabric subtype per Matter Core Spec:
            // `_I<compressed_fabric_id>._sub._matter._tcp.local.` lets a
            // controller browse for nodes of a given fabric without
            // already knowing each node's id.
            let (subtype_i, wb) = write_split!(wb, "_I{:016X}", compressed_fabric_id)?;
            let (txt_sai, wb) = write_txt_num(wb, sai)?;
            let (txt_sii, wb) = write_txt_num(wb, sii)?;
            let (txt_sat, wb) = write_txt_num(wb, sat)?;

            // Per Matter Core Spec, T is a bitmap:
            // bit 1 (value 2) = TCP client, bit 2 (value 4) = TCP server
            let txt_t = tcp_capability.as_txt_value();

            // Some mDNS responders do not accept empty TXT records
            let txt_dummy = if [txt_sai, txt_sii, txt_sat, txt_t, txt_icd]
                .iter()
                .all(|value| value.is_empty())
            {
                "DUMMY"
            } else {
                ""
            };

            let txt_kvs = [
                ("SAI", txt_sai),
                ("SII", txt_sii),
                ("SAT", txt_sat),
                ("T", txt_t),
                ("ICD", txt_icd),
                ("DUMMY", txt_dummy),
            ]
            .into_iter()
            .filter(|(_, v)| !v.is_empty());

            Ok((
                MdnsLocalService {
                    name,
                    service: "_matter",
                    protocol: "_tcp",
                    service_protocol: "_matter._tcp",
                    port: matter_port,
                    service_subtypes: EitherIter::First(core::iter::once(subtype_i)),
                    txt_kvs: EitherIter::First(txt_kvs),
                },
                wb.into_buf(),
            ))
        }
        MatterLocalService::Commissionable {
            id,
            discriminator,
            enhanced,
        } => {
            let mut wb = WriteBuf::new(buf);

            let (name, mut wb) = write_split!(wb, "{:016X}", id)?;

            let (subtype_discr, mut wb) = write_split!(wb, "_L{}", *discriminator)?;
            let (subtype_short_discr, mut wb) =
                write_split!(wb, "_S{}", compute_short_discriminator(*discriminator))?;
            let (subtype_v, mut wb) = write_split!(wb, "_V{}", dev_det.vid)?;
            let (subtype_t, wb) = if let Some(dt) = dev_det.device_type {
                write_split!(wb, "_T{}", dt)?
            } else {
                ("", wb)
            };

            let service_subtypes = [
                subtype_discr,
                subtype_short_discr,
                subtype_v,
                subtype_t,
                "_CM",
            ]
            .into_iter()
            .filter(|s| !s.is_empty());

            let (txt_discr, mut wb) = write_txt_num(wb, Some((*discriminator).into()))?;
            let (txt_vid_pid, wb) = write_split!(wb, "{}+{}", dev_det.vid, dev_det.pid)?;
            let (txt_sai, wb) = write_txt_num(wb, sai)?;
            let (txt_sii, wb) = write_txt_num(wb, sii)?;
            let (txt_sat, mut wb) = write_txt_num(wb, sat)?;
            let (txt_dn, mut wb) = write_split!(wb, "{}", dev_det.device_name)?;
            let (txt_pi, wb) = write_split!(wb, "{}", dev_det.pairing_instruction)?;
            let (txt_ph, wb) = write_txt_num(wb, Some(dev_det.pairing_hint.bits()))?;
            let (txt_dt, wb) = write_txt_num(wb, dev_det.device_type.map(u32::from))?;

            let txt_kvs = [
                ("D", txt_discr),
                ("CM", if *enhanced { "2" } else { "1" }),
                ("VP", txt_vid_pid),
                ("SAI", txt_sai),
                ("SII", txt_sii),
                ("SAT", txt_sat),
                ("DN", txt_dn),
                ("PI", txt_pi),
                ("PH", txt_ph),
                ("DT", txt_dt),
                ("T", tcp_capability.as_txt_value()),
                ("ICD", txt_icd),
            ]
            .into_iter()
            .filter(|(_, v)| !v.is_empty());

            Ok((
                MdnsLocalService {
                    name,
                    service: "_matterc",
                    protocol: "_udp",
                    service_protocol: "_matterc._udp",
                    port: matter_port,
                    service_subtypes: EitherIter::Second(service_subtypes),
                    txt_kvs: EitherIter::Second(txt_kvs),
                },
                wb.into_buf(),
            ))
        }
    }
}

/// Write `value`, if any, as the value of a TXT key; an absent one leaves the
/// value empty, which drops the key.
///
/// Shared by all the numeric keys, so that their formatting is not
/// instantiated once per key.
#[inline(never)]
fn write_txt_num(
    mut wb: WriteBuf<'_>,
    value: Option<u32>,
) -> Result<(&str, WriteBuf<'_>), NetworkError> {
    if let Some(value) = value {
        Ok(write_split!(wb, "{}", value)?)
    } else {
        Ok(("", wb))
    }
}

fn compute_short_discriminator(discriminator: u16) -> u16 {
    const SHORT_DISCRIMINATOR_MASK: u16 = 0xF00;
    const SHORT_DISCRIMINATOR_SHIFT: u16 = 8;

    (discriminator & SHORT_DISCRIMINATOR_MASK) >> SHORT_DISCRIMINATOR_SHIFT
}

impl MatterRemoteService {
    /// The DNS-SD service type (without domain) this remote service lives under:
    /// `_matter._tcp` for operational nodes, `_matterc._udp` for commissionable
    /// ones. Used by OS-backed responders that resolve via a `(name, type, domain)`
    /// API rather than a fully-qualified instance name.
    pub fn service_type(&self) -> &'static str {
        match self {
            Self::Operational { .. } => "_matter._tcp",
            Self::Commissionable { .. } => "_matterc._udp",
        }
    }

    /// Write the fully-qualified mDNS instance name for this service into `buf`.
    ///
    /// This is the name to issue SRV/TXT/A/AAAA queries against when resolving.
    pub fn instance_name(&self, buf: &mut String<128>) {
        buf.clear();

        match self {
            Self::Operational {
                compressed_fabric_id,
                node_id,
            } => {
                write_unwrap!(
                    buf,
                    "{:016X}-{:016X}._matter._tcp.local",
                    compressed_fabric_id,
                    node_id
                );
            }
            Self::Commissionable { id } => {
                write_unwrap!(buf, "{:016X}._matterc._udp.local", id);
            }
        }
    }

    /// The service-type suffix labels that follow the leading instance label:
    /// `_matter`/`_tcp`/`local` for operational nodes, `_matterc`/`_udp`/`local`
    /// for commissionable ones.
    fn suffix_labels(&self) -> &'static [&'static str] {
        match self {
            Self::Operational { .. } => &["_matter", "_tcp", "local"],
            Self::Commissionable { .. } => &["_matterc", "_udp", "local"],
        }
    }

    /// The mDNS instance-name labels for this service: the leading hex id label
    /// (written into `buf`) followed by the static service-type labels. Used to
    /// build a query name directly from labels (via `NameSlice`), avoiding a
    /// full-name buffer + re-parse.
    pub(crate) fn query_name_labels<'b>(&self, buf: &'b mut String<33>) -> [&'b str; 4] {
        buf.clear();

        match self {
            Self::Operational {
                compressed_fabric_id,
                node_id,
            } => {
                write_unwrap!(buf, "{:016X}-{:016X}", compressed_fabric_id, node_id);
                [buf.as_str(), "_matter", "_tcp", "local"]
            }
            Self::Commissionable { id } => {
                write_unwrap!(buf, "{:016X}", id);
                [buf.as_str(), "_matterc", "_udp", "local"]
            }
        }
    }

    /// Whether the given mDNS instance (as a label iterator) refers to this
    /// service. Walks the labels directly: the first label must hold the matching
    /// hex id(s), and the remaining labels the service-type suffix (compared
    /// case-insensitively). No name is ever rendered into a buffer - it reads the
    /// `domain` (or OS) name's labels in place.
    pub fn matches_instance<I: ToLabelIter>(&self, instance: &I) -> bool {
        // Skip the empty root label that absolute names carry.
        let mut labels = instance.iter_labels().filter(|l| !l.is_empty());

        let Some(first) = labels.next() else {
            return false;
        };

        // The remaining labels must be exactly the service-type suffix.
        let mut suffix = self.suffix_labels().iter();
        for label in labels {
            match suffix.next() {
                Some(expected) if label.as_slice().eq_ignore_ascii_case(expected.as_bytes()) => {}
                _ => return false,
            }
        }
        if suffix.next().is_some() {
            return false;
        }

        // The first label holds the hex id(s).
        let Ok(first) = core::str::from_utf8(first.as_slice()) else {
            return false;
        };

        match self {
            Self::Operational {
                compressed_fabric_id,
                node_id,
            } => {
                let Some((fabric, node)) = first.split_once('-') else {
                    return false;
                };

                parse_hex_u64(fabric) == Some(*compressed_fabric_id)
                    && parse_hex_u64(node) == Some(*node_id)
            }
            Self::Commissionable { id } => parse_hex_u64(first) == Some(*id),
        }
    }
}

/// A utility type for expanding a `MatterLocalService` type into a full mDNS service description
///
/// Useful as an implementation detail when interfacing with OS-specific mDNS libraries.
pub struct MdnsLocalService<'a, S, T>
where
    S: Iterator<Item = &'a str> + Clone,
    T: Iterator<Item = (&'a str, &'a str)> + Clone,
{
    /// The name of the service, typically the mDNS name
    pub name: &'a str,
    /// The service type, e.g. "_matter" or "_matterc"
    pub service: &'a str,
    /// The protocol used, e.g. "_tcp" or "_udp"
    pub protocol: &'a str,
    /// The service and protocol combined, e.g. "_matter._tcp" or "_matterc._udp"
    pub service_protocol: &'a str,
    /// The port number the service is running on
    pub port: u16,
    /// Optional service subtypes, e.g. "_L1234" or "_S12"
    pub service_subtypes: S,
    /// Key-value pairs for TXT records, e.g. ("D", "1234")
    pub txt_kvs: T,
}

/// A borrowed, lazily-evaluated view of a single Matter service discovered over
/// mDNS - the *query-side* analog of the publish-side [`MdnsLocalService`].
///
/// Mirroring `MdnsLocalService`, it carries `addrs` and `txt` as **iterators**
/// rather than collected buffers, so neither the builtin parser nor the OS-backed
/// responders need a fixed-size, upper-bounded scratch `Vec`.
///
/// Type parameters (bounds applied at the use sites, not here):
/// - `I`: the instance name as a label iterator (`domain`'s `ToLabelIter`) - a
///   `ParsedName` straight from the packet for the builtin parser, a [`DottedName`]
///   over the OS backends' native `&str`. Matched label-by-label, never rendered
///   to a buffer.
/// - `A`: an `Iterator<Item = IpAddr>` over the service's addresses.
/// - `T`: an `Iterator<Item = (&str, &str)>` over the raw TXT key/value pairs.
#[derive(Debug, Clone, Copy)]
pub struct MdnsRemoteService<I, A, T> {
    /// The mDNS instance name, e.g. `ABCD1234._matterc._udp.local` for a
    /// commissionable node or `<fab>-<node>._matter._tcp.local` for an
    /// operational one.
    pub instance_name: I,
    /// The port from the SRV record, if present.
    pub port: Option<u16>,
    /// The service's addresses (A/AAAA records).
    pub addrs: A,
    /// The raw TXT key/value pairs.
    pub txt: T,
    /// The IPv6 scope (zone) id — the interface index the service was discovered
    /// on. Required to make a **link-local** (`fe80::/10`) address routable: the
    /// kernel cannot pick an egress interface for a link-local destination
    /// without it. `0` (the kernel's own "unscoped" sentinel) when the backend
    /// can't supply it; only relevant for link-local IPv6 results.
    pub scope_id: u32,
}

impl<'a, I, A, T> MdnsRemoteService<I, A, T>
where
    T: Iterator<Item = (&'a str, &'a str)> + Clone,
{
    /// Parse the peer's MRP/session parameters from this answer's TXT records
    /// (Matter Core spec), returned as `(SII, SAI, SAT)` in milliseconds
    /// (session idle interval / active interval / active threshold).
    pub fn session_params(&self) -> (Option<u32>, Option<u32>, Option<u16>) {
        let (mut sii, mut sai, mut sat) = (None, None, None);

        for (key, value) in self.txt.clone() {
            if key.eq_ignore_ascii_case("SII") {
                sii = value.parse().ok();
            } else if key.eq_ignore_ascii_case("SAI") {
                sai = value.parse().ok();
            } else if key.eq_ignore_ascii_case("SAT") {
                sat = value.parse().ok();
            }
        }

        (sii, sai, sat)
    }

    /// Whether the peer advertises that it accepts **TCP** connections, from the
    /// `T` TXT key.
    ///
    /// `T` is a bitmap: bit 1 (value 2) marks a TCP client, bit 2 (value 4) a TCP
    /// server. Only the server bit matters to an initiator - it is the peer's
    /// willingness to be connected *to*. An absent or unparsable `T` means no TCP
    /// (the key is omitted entirely by nodes without TCP support).
    pub fn supports_tcp_server(&self) -> bool {
        for (key, value) in self.txt.clone() {
            if key.eq_ignore_ascii_case("T") {
                return value.parse::<u32>().is_ok_and(|t| t & 0x04 != 0);
            }
        }

        false
    }

    /// Whether the peer advertises that it operates as a Long Idle Time ICD,
    /// from the `ICD` TXT key (`1`; `0` is an ICD operating as a SIT).
    pub fn long_idle(&self) -> bool {
        self.txt
            .clone()
            .any(|(key, value)| key.eq_ignore_ascii_case("ICD") && value == "1")
    }
}

/// A lazy iterator over the `key=value` pairs of raw DNS-SD TXT data.
///
/// Splits the data into its length-prefixed character strings (then each on
/// its first `=`) on the fly, so no TXT buffer is materialized. Entries that
/// aren't valid UTF-8 or lack a `=` are skipped.
#[derive(Debug, Clone, Copy)]
pub struct MdnsTxt<'a> {
    /// Raw TXT data: a sequence of length-prefixed character strings.
    data: &'a [u8],
    pos: usize,
}

impl<'a> MdnsTxt<'a> {
    /// An empty TXT iterator (for answers carrying no TXT record).
    pub const fn empty() -> Self {
        Self { data: &[], pos: 0 }
    }

    /// Wrap raw TXT data (a sequence of length-prefixed character strings).
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl<'a> Iterator for MdnsTxt<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<(&'a str, &'a str)> {
        while self.pos < self.data.len() {
            let len = self.data[self.pos] as usize;
            let start = self.pos + 1;
            let end = (start + len).min(self.data.len());
            self.pos = end;

            if let Ok(s) = core::str::from_utf8(&self.data[start..end]) {
                if let Some(eq) = s.find('=') {
                    return Some((&s[..eq], &s[eq + 1..]));
                }
            }
        }

        None
    }
}

/// Filter criteria for discovering commissionable devices.
///
/// This filter is used by mDNS discovery implementations to narrow down
/// the search for commissionable Matter devices on the local network.
///
/// The mDNS subtype filtering supports discriminator, short discriminator,
/// vendor ID, device type, and commissioning mode. Product ID filtering
/// is done post-discovery by checking TXT records.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CommissionableFilter {
    /// Filter by long discriminator (12-bit)
    pub discriminator: Option<u16>,
    /// Filter by short discriminator (4-bit, derived from long discriminator)
    pub short_discriminator: Option<u8>,
    /// Filter by vendor ID
    pub vendor_id: Option<u16>,
    /// Filter by product ID (applied post-discovery via TXT record check)
    pub product_id: Option<u16>,
    /// Filter by device type (uses `_T{type}` subtype)
    pub device_type: Option<u32>,
    /// Filter to only find devices in commissioning mode (uses `_CM` subtype)
    pub commissioning_mode_only: bool,
}

impl CommissionableFilter {
    /// A filter that discovers the device a QR code describes.
    ///
    /// A QR code carries the **full 12-bit** discriminator, so this filters on
    /// `discriminator` and can narrow discovery to a single device. (Contrast
    /// [`Self::for_pairing_code`], which can only filter on the short
    /// discriminator.)
    ///
    /// Only the discriminator is set. The vendor and product IDs are deliberately
    /// *not* included even though the QR carries them: per the Matter Core spec a
    /// device may advertise an **anonymized** Product ID of 0 during discovery, so
    /// filtering on the QR's PID would fail to find such a device. Add them to the
    /// returned filter if the extra selectivity is wanted and the device is known
    /// not to anonymize.
    pub fn for_qr_code(qr: &QrPayload<'_, &[u8]>) -> Self {
        Self {
            discriminator: Some(qr.discriminator()),
            ..Default::default()
        }
    }

    /// A filter that discovers the device a manual pairing code (parsed with
    /// [`QrPayload::parse_pairing_code`]) describes.
    ///
    /// A manual pairing code only carries the **short** (4-bit) discriminator, so
    /// this necessarily filters on `short_discriminator` - which narrows discovery
    /// to 1-in-16 devices rather than to exactly one. The short value must not end
    /// up in the full-discriminator field, where it would match nothing.
    ///
    /// The vendor and product IDs are not included even when the 21-digit variant
    /// carries them, since a device may advertise an anonymized Product ID of 0
    /// during discovery.
    pub fn for_pairing_code(code: &QrPayload<'_, ()>) -> Self {
        Self {
            short_discriminator: Some(code.short_discriminator()),
            ..Default::default()
        }
    }

    /// Build the mDNS service type string for browsing commissionable devices.
    ///
    /// If the filter specifies a discriminator, short discriminator, vendor ID,
    /// device type, or commissioning mode, the service type will include the
    /// appropriate subtype for more efficient discovery.
    ///
    /// The priority order for subtypes is:
    /// 1. Long discriminator (`_L{disc}`)
    /// 2. Short discriminator (`_S{short}`)
    /// 3. Vendor ID (`_V{vid}`)
    /// 4. Device type (`_T{type}`)
    /// 5. Commissioning mode (`_CM`)
    ///
    /// Note: Product ID is not included in the service type because the Matter
    /// specification only defines it as part of the VP TXT record, not as a subtype.
    ///
    /// # Arguments
    /// * `buf` - A mutable string buffer to write the service type into
    /// * `include_local` - Whether to append `.local` suffix (needed for raw DNS queries)
    pub fn service_type(&self, buf: &mut String<64>, include_local: bool) {
        buf.clear();
        let suffix = if include_local { ".local" } else { "" };

        let mut sbuf = String::<24>::new();
        if let Some(sub) = self.subtype(&mut sbuf) {
            write_unwrap!(buf, "{}._sub._matterc._udp{}", sub, suffix);
        } else {
            write_unwrap!(buf, "_matterc._udp{}", suffix);
        }
    }

    /// The single most-selective browse subtype label this filter offers,
    /// written into `buf`, in the priority order `_L` > `_S` > `_V` > `_T` >
    /// `_CM` (see [`CommissionableFilter::service_type`]), or `None` for an
    /// unfiltered browse. Used to build the browse query name directly from
    /// labels (via `NameSlice`), and as the single source of the priority logic.
    pub(crate) fn subtype<'b>(&self, buf: &'b mut String<24>) -> Option<&'b str> {
        buf.clear();

        if let Some(disc) = self.discriminator {
            write_unwrap!(buf, "_L{}", disc);
        } else if let Some(short_disc) = self.short_discriminator {
            write_unwrap!(buf, "_S{}", short_disc);
        } else if let Some(vid) = self.vendor_id {
            write_unwrap!(buf, "_V{}", vid);
        } else if let Some(dt) = self.device_type {
            write_unwrap!(buf, "_T{}", dt);
        } else if self.commissioning_mode_only {
            write_unwrap!(buf, "_CM");
        } else {
            return None;
        }

        Some(buf.as_str())
    }

    /// Whether a discovered [`MdnsRemoteService`] matches this filter (AND over
    /// all non-`None` fields).
    pub fn matches<'a, I, A, T>(&self, service: &MdnsRemoteService<I, A, T>) -> bool
    where
        T: Iterator<Item = (&'a str, &'a str)> + Clone,
    {
        self.matches_txt(service.txt.clone())
    }

    /// Whether a discovered commissionable node matches **all** of this filter's
    /// non-`None` fields (AND semantics); an empty filter matches everything.
    ///
    /// The single, allocation-free filter primitive - it reads the relevant
    /// Matter commissionable TXT records (`D`, `VP`, `CM`, `DT`) straight off an
    /// iterator of `(key, value)` pairs, so both the builtin browse path (via
    /// [`CommissionableFilter::matches`]) and the OS-backed responders
    /// (which hand it their native TXT records) share one implementation.
    fn matches_txt<'a, I>(&self, txt: I) -> bool
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut discriminator: Option<u16> = None;
        let mut vendor_id: Option<u16> = None;
        let mut product_id: Option<u16> = None;
        let mut device_type: Option<u32> = None;
        let mut commissioning = CommissioningMode::Disabled;

        for (key, value) in txt {
            if key.eq_ignore_ascii_case("D") {
                discriminator = value.parse::<u16>().ok().filter(|d| *d <= 0xFFF);
            } else if key.eq_ignore_ascii_case("VP") {
                if let Some(plus) = value.find('+') {
                    vendor_id = value[..plus].parse::<u16>().ok();
                    product_id = value[plus + 1..].parse::<u16>().ok();
                } else {
                    vendor_id = value.parse::<u16>().ok();
                }
            } else if key.eq_ignore_ascii_case("CM") {
                commissioning = CommissioningMode::from_txt_value(value);
            } else if key.eq_ignore_ascii_case("DT") {
                device_type = value.parse::<u32>().ok();
            }
        }

        if let Some(want) = self.discriminator {
            if discriminator != Some(want) {
                return false;
            }
        }

        if let Some(want) = self.short_discriminator {
            // Short discriminator is the upper 4 bits of the 12-bit discriminator.
            if discriminator.map(|d| (d >> 8) as u8) != Some(want) {
                return false;
            }
        }

        if let Some(want) = self.vendor_id {
            if vendor_id != Some(want) {
                return false;
            }
        }

        if let Some(want) = self.product_id {
            if product_id != Some(want) {
                return false;
            }
        }

        if let Some(want) = self.device_type {
            if device_type != Some(want) {
                return false;
            }
        }

        !self.commissioning_mode_only || commissioning.is_commissionable()
    }
}

/// Commissioning mode values for Matter devices.
///
/// This indicates whether a device is in commissioning mode and what type
/// of commissioning window is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
enum CommissioningMode {
    /// Device is not in commissioning mode
    #[default]
    Disabled = 0,
    /// Basic commissioning window is open
    Basic = 1,
    /// Enhanced commissioning window is open (with passcode verifier)
    Enhanced = 2,
}

impl CommissioningMode {
    /// Parse a commissioning mode from a string value.
    fn from_txt_value(value: &str) -> Self {
        match value {
            "1" => Self::Basic,
            "2" => Self::Enhanced,
            _ => Self::Disabled,
        }
    }

    /// Returns true if the device is in any commissioning mode.
    fn is_commissionable(&self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

/// A textual, dotted mDNS name (e.g. `ABCD1234._matterc._udp.local`) viewed as a
/// sequence of labels, **borrowing** the string - no allocation.
///
/// Lets the OS-backed responders hand their native `&str` instance names to the
/// shared [`MdnsRemoteService`] machinery (which matches label-by-label via
/// [`ToLabelIter`]) without rendering anything.
#[derive(Debug, Clone, Copy)]
pub struct DottedName<'a>(pub &'a str);

impl ToLabelIter for DottedName<'_> {
    type LabelIter<'t>
        = core::iter::Map<core::str::Split<'t, char>, fn(&str) -> &Label>
    where
        Self: 't;

    fn iter_labels(&self) -> Self::LabelIter<'_> {
        /// Reinterpret a single textual label as a `domain` [`Label`]; an over-long
        /// (invalid) label folds to the empty root label, which won't match anything.
        fn str_to_label(s: &str) -> &Label {
            Label::from_slice(s.as_bytes()).unwrap_or_else(|_| Label::root())
        }

        self.0
            .trim_end_matches('.')
            .split('.')
            .map(str_to_label as fn(&str) -> &Label)
    }
}

/// The result of a successful `Transport::resolve`: the
/// peer's address plus its advertised MRP/session parameters (`SII`/`SAI`/`SAT`
/// = session idle interval / active interval / active threshold, milliseconds).
///
/// The params are carried out so the CASE initiator can seed the new session's
/// MRP backoff from the peer's advertised values rather than local defaults.
#[derive(Debug, Clone)]
pub struct ResolvedNode {
    /// The resolved peer addresses, **best-scored first** (see
    /// [`score_ip_address`]), each already carrying its IPv6 scope where one
    /// applies. Never empty.
    ///
    /// More than one is carried because the best-scored address is not
    /// necessarily the reachable one, so the CASE initiator walks the list until
    /// a handshake completes - see [`MAX_RESOLVE_CANDIDATES`].
    pub addrs: Vec<SocketAddr, MAX_RESOLVE_CANDIDATES>,
    /// Whether the peer advertised TCP server support (the `T` TXT key).
    pub tcp_capable: bool,
    /// Session Idle Interval (`SII`), milliseconds.
    pub sii: Option<u32>,
    /// Session Active Interval (`SAI`), milliseconds.
    pub sai: Option<u32>,
    /// Session Active Threshold (`SAT`), milliseconds.
    pub sat: Option<u16>,
    /// Whether the peer advertised that it operates as a Long Idle Time ICD
    /// (the `ICD` TXT key).
    pub long_idle: bool,
}

impl ResolvedNode {
    /// The best-scored candidate address.
    ///
    /// [`Self::addrs`] is never empty, so this only returns `None` for a
    /// hand-constructed value.
    pub fn addr(&self) -> Option<SocketAddr> {
        self.addrs.first().copied()
    }

    /// The MRP parameters to seed a handshake with this peer.
    ///
    /// A Long Idle Time ICD is reached only while it is active, after it checked
    /// in or reported, so the retransmissions towards it follow its active
    /// interval, whatever idle interval it may still advertise; a retransmission
    /// paced by that would arrive after it went back to sleep.
    pub fn peer_mrp_params(&self) -> PeerMrpParams {
        let sii = if self.long_idle {
            Some(self.sai.unwrap_or(mrp::MRP_BASE_RETRY_INTERVAL_MS))
        } else {
            self.sii
        };

        PeerMrpParams {
            sii,
            sai: self.sai,
            sat: self.sat,
        }
    }
}

cfg_if! {
    if #[cfg(feature = "max-resolve-candidates-8")] {
        /// How many candidate peer addresses are kept for a single resolve, i.e. how
        /// many addresses the CASE initiator can fall back through when the
        /// best-scored one turns out to be unreachable. Configurable via the
        /// `max-resolve-candidates-*` features.
        pub const MAX_RESOLVE_CANDIDATES: usize = 8;
    } else if #[cfg(feature = "max-resolve-candidates-6")] {
        /// How many candidate peer addresses are kept for a single resolve, i.e. how
        /// many addresses the CASE initiator can fall back through when the
        /// best-scored one turns out to be unreachable. Configurable via the
        /// `max-resolve-candidates-*` features.
        pub const MAX_RESOLVE_CANDIDATES: usize = 6;
    } else if #[cfg(feature = "max-resolve-candidates-5")] {
        /// How many candidate peer addresses are kept for a single resolve, i.e. how
        /// many addresses the CASE initiator can fall back through when the
        /// best-scored one turns out to be unreachable. Configurable via the
        /// `max-resolve-candidates-*` features.
        pub const MAX_RESOLVE_CANDIDATES: usize = 5;
    } else if #[cfg(feature = "max-resolve-candidates-3")] {
        /// How many candidate peer addresses are kept for a single resolve, i.e. how
        /// many addresses the CASE initiator can fall back through when the
        /// best-scored one turns out to be unreachable. Configurable via the
        /// `max-resolve-candidates-*` features.
        pub const MAX_RESOLVE_CANDIDATES: usize = 3;
    } else if #[cfg(feature = "max-resolve-candidates-2")] {
        /// How many candidate peer addresses are kept for a single resolve, i.e. how
        /// many addresses the CASE initiator can fall back through when the
        /// best-scored one turns out to be unreachable. Configurable via the
        /// `max-resolve-candidates-*` features.
        pub const MAX_RESOLVE_CANDIDATES: usize = 2;
    } else if #[cfg(feature = "max-resolve-candidates-1")] {
        /// How many candidate peer addresses are kept for a single resolve, i.e. how
        /// many addresses the CASE initiator can fall back through when the
        /// best-scored one turns out to be unreachable. Configurable via the
        /// `max-resolve-candidates-*` features.
        ///
        /// No failover: only the best-scored address is ever tried.
        pub const MAX_RESOLVE_CANDIDATES: usize = 1;
    } else { // Default (`max-resolve-candidates-4`)
        /// How many candidate peer addresses are kept for a single resolve, i.e. how
        /// many addresses the CASE initiator can fall back through when the
        /// best-scored one turns out to be unreachable. Configurable via the
        /// `max-resolve-candidates-*` features.
        pub const MAX_RESOLVE_CANDIDATES: usize = 4;
    }
}

/// A single ranked candidate address for a resolved peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedAddr {
    /// The peer address.
    pub ip: IpAddr,
    /// IPv6 scope (zone) id for a link-local `ip`; 0 otherwise. See
    /// [`MdnsRemoteService::scope_id`].
    pub scope_id: u32,
    /// The score `ip` was ranked by (see [`score_ip_address_on_link`]).
    /// Candidates are kept in descending score order.
    pub score: u8,
}

/// Merge one address into a ranked candidate list, keeping it sorted by
/// descending score, free of duplicates, and bounded to
/// [`MAX_RESOLVE_CANDIDATES`].
///
/// Returns `true` if the list changed. A duplicate, or an address that scores
/// below every candidate in an already-full list, is dropped.
pub(crate) fn merge_resolve_candidate(
    addrs: &mut Vec<ResolvedAddr, MAX_RESOLVE_CANDIDATES>,
    candidate: ResolvedAddr,
) -> bool {
    if addrs.iter().any(|c| c.ip == candidate.ip) {
        return false;
    }

    let pos = addrs
        .iter()
        .position(|c| c.score < candidate.score)
        .unwrap_or(addrs.len());

    if pos >= MAX_RESOLVE_CANDIDATES {
        // Worse than every candidate already kept, and there is no room.
        return false;
    }

    if addrs.is_full() {
        addrs.pop();
    }

    // `pos <= addrs.len()` and the list has room, so this cannot fail.
    let _ = addrs.insert(pos, candidate);

    true
}

/// The state of the single in-flight mDNS resolve "rendezvous" shared between
/// `Transport::resolve` callers and the running mDNS
/// responder.
///
/// At most one resolve is in flight at a time; callers serialize on the `Idle`
/// state. See `Matter::resolve` for the protocol.
#[derive(Debug, Clone)]
pub(crate) enum MdnsResolveState {
    /// No resolve in progress; a caller may place a request.
    Idle,
    /// A caller has placed a request; the responder has not yet picked it up.
    Requested { service: MatterRemoteService },
    /// The responder picked up the request and sent the query; awaiting an answer.
    InFlight { service: MatterRemoteService },
    /// The responder deposited the resolved addresses + MRP/session params.
    ///
    /// No `service` is carried: the rendezvous is single-slot, so the only waiter
    /// that can observe this is the one whose request the responder resolved.
    Resolved {
        /// The candidate addresses, best-scored first and never empty. Further
        /// deposits for the same in-flight target merge into this list, so a
        /// backend that surfaces one address per callback (Avahi, zeroconf)
        /// accumulates candidates the same way a backend that hands over a whole
        /// packet (the builtin responder) does.
        addrs: Vec<ResolvedAddr, MAX_RESOLVE_CANDIDATES>,
        port: u16,
        tcp_capable: bool,
        sii: Option<u32>,
        sai: Option<u32>,
        sat: Option<u16>,
        long_idle: bool,
    },
}

/// How many ids one window of a
/// [`Transport::browse`](crate::Transport::browse) collects. Small and
/// fixed (no heap): more nodes just take more windows.
pub(crate) const MAX_BROWSE_IDS: usize = 6;

/// The nodes an mDNS browse request holds (see [`MAX_BROWSE_IDS`]).
pub(crate) type BrowseIds = Vec<MdnsBrowseMatch, MAX_BROWSE_IDS>;

/// What an mDNS browse looks for.
///
/// An mDNS responder awaits one with
/// [`MdnsResponder::wait_browse_request`](crate::MdnsResponder::wait_browse_request),
/// browses the service it names, and deposits what it finds with
/// [`Transport::try_deposit_mdns_browse`](crate::Transport::try_deposit_mdns_browse).
#[derive(Debug, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MdnsBrowseQuery {
    /// Commissionable nodes matching the filter.
    Commissionable(CommissionableFilter),
    /// The operational nodes of the fabric with this compressed fabric ID, or
    /// of every fabric if `None`.
    Operational { compressed_fabric_id: Option<u64> },
}

impl MdnsBrowseQuery {
    /// The DNS-SD service type browsed, without subtype or domain:
    /// `_matterc._udp` or `_matter._tcp`.
    pub fn base_service_type(&self) -> &'static str {
        match self {
            Self::Commissionable(_) => "_matterc._udp",
            Self::Operational { .. } => "_matter._tcp",
        }
    }

    /// Whether a found instance must be resolved before it is deposited: a
    /// commissionable one is matched by its TXT records, while an operational
    /// one needs only its instance name.
    pub fn needs_resolve(&self) -> bool {
        matches!(self, Self::Commissionable(_))
    }

    /// The labels of [`Self::base_service_type`], e.g. `["_matter", "_tcp"]`.
    pub(crate) fn base_service_labels(&self) -> [&'static str; 2] {
        match self {
            Self::Commissionable(_) => ["_matterc", "_udp"],
            Self::Operational { .. } => ["_matter", "_tcp"],
        }
    }

    /// The service type to browse, narrowed to the most selective subtype (see
    /// [`Self::subtype`]), with `.local` appended if `include_local`.
    pub fn service_type(&self, buf: &mut String<64>, include_local: bool) {
        buf.clear();
        let suffix = if include_local { ".local" } else { "" };

        let mut sbuf = String::<24>::new();
        if let Some(sub) = self.subtype(&mut sbuf) {
            write_unwrap!(buf, "{}._sub.{}{}", sub, self.base_service_type(), suffix);
        } else {
            write_unwrap!(buf, "{}{}", self.base_service_type(), suffix);
        }
    }

    /// The most selective browse subtype label, written into `buf`: that of the
    /// [`CommissionableFilter`], or `_I<compressed fabric id>` for an operational
    /// browse of one fabric. `None` for an unfiltered browse.
    pub(crate) fn subtype<'b>(&self, buf: &'b mut String<24>) -> Option<&'b str> {
        match self {
            Self::Commissionable(filter) => filter.subtype(buf),
            Self::Operational {
                compressed_fabric_id: Some(compressed_fabric_id),
            } => {
                buf.clear();
                write_unwrap!(buf, "_I{:016X}", compressed_fabric_id);

                Some(buf.as_str())
            }
            Self::Operational {
                compressed_fabric_id: None,
            } => None,
        }
    }

    /// A discovered service, if it matches this query.
    pub(crate) fn matching<'a, I, A, T>(
        &self,
        service: &MdnsRemoteService<I, A, T>,
    ) -> Option<MdnsBrowseMatch>
    where
        I: ToLabelIter,
        T: Iterator<Item = (&'a str, &'a str)> + Clone,
    {
        match self {
            Self::Commissionable(filter) => commissionable_instance_id(&service.instance_name)
                .filter(|_| filter.matches(service))
                .map(|id| MdnsBrowseMatch::Commissionable { id }),
            Self::Operational {
                compressed_fabric_id: wanted,
            } => operational_instance_ids(&service.instance_name)
                .filter(|(fabric, _)| wanted.is_none_or(|wanted| *fabric == wanted))
                .map(
                    |(compressed_fabric_id, node_id)| MdnsBrowseMatch::Operational {
                        compressed_fabric_id,
                        node_id,
                    },
                ),
        }
    }
}

/// A node an mDNS browse found, as its instance name identifies it. Ordered
/// as [`Transport::browse`](crate::Transport::browse) reports them.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MdnsBrowseMatch {
    /// A commissionable node, by its instance id.
    Commissionable { id: u64 },
    /// An operational node: the compressed fabric ID of its fabric, and its
    /// node ID on it.
    Operational {
        compressed_fabric_id: u64,
        node_id: u64,
    },
}

/// A browse request: what to look for, and the smallest matches above `after`
/// found so far.
#[derive(Debug, Clone)]
pub(crate) struct MdnsBrowse {
    pub query: MdnsBrowseQuery,
    pub after: Option<MdnsBrowseMatch>,
    pub ids: BrowseIds,
}

/// The state of the single mDNS **browse** "rendezvous" shared between
/// [`Transport::browse`](crate::Transport::browse) callers and the
/// running mDNS responder. At most one browse is in flight at a time.
#[derive(Debug, Clone)]
pub(crate) enum MdnsBrowseState {
    /// No browse in progress; a caller may place a request.
    Idle,
    /// A caller has placed a request; not yet picked up.
    Requested(MdnsBrowse),
    /// The responder picked up the request and is browsing.
    InFlight(MdnsBrowse),
}

/// Score an IP address for prioritization; higher is more preferred.
///
/// Convenience wrapper over [`score_ip_address_on_link`] for callers that have no
/// knowledge of the local interface addresses.
pub fn score_ip_address(addr: &IpAddr) -> u8 {
    score_ip_address_on_link(addr, &[])
}

/// Score an IP address for prioritization; higher is more preferred.
///
/// The Matter Core Specification prescribes no ordering: it accepts a global
/// unicast, a link-local or a unique local address equally as an operational
/// address, and the only related requirement is that a peer must not be assumed
/// reachable at a single address. The ladder below therefore encodes reachability
/// heuristics rather than a spec rule, and follows the ordering the CHIP SDK
/// resolves with, so both stacks pick the same address for the same
/// advertisement:
///
/// 1. Link-local IPv6 - reachability is implied by the discovery itself: mDNS is
///    link-scoped, so an answer received over multicast DNS proves the peer is on
///    the link. It also never renumbers and depends on no router.
/// 2. Global unicast sharing a prefix with a local address - provably on-link
///    too, without depending on the answer having arrived over the link.
/// 3. Unique local sharing a prefix with a local address - likewise on-link.
/// 4. Global unicast - routable, but possibly only via a router.
/// 5. Unique local - routable, but possibly only via a router.
/// 6. IPv4 - outside the Matter operational addressing model; last resort.
/// 7. Any other IPv6 (multicast, unspecified, IPv4-mapped) - unusable.
///
/// Ranking link-local first is only safe together with the candidate list the
/// resolver keeps: an answer relayed across a subnet boundary - by an mDNS
/// reflector, or by the DNS-SD proxy of a Thread border router - carries a
/// link-local address that scores highest yet cannot be reached, so the initiator
/// must be able to fall back to the next candidate. See
/// [`MAX_RESOLVE_CANDIDATES`].
///
/// `local_ipv6` are the IPv6 addresses configured on the local interface, used
/// for the two "shares a prefix" tiers. Pass `&[]` when they are unknown - which
/// is the case for every OS-backed responder, as those delegate the host records
/// to a daemon and never see the addresses themselves.
pub fn score_ip_address_on_link(addr: &IpAddr, local_ipv6: &[Ipv6Addr]) -> u8 {
    match addr {
        IpAddr::V6(ipv6) => {
            if ipv6.is_unicast_link_local() {
                70
            } else if is_ipv6_global_unicast(ipv6) {
                if shares_prefix(ipv6, local_ipv6) {
                    60
                } else {
                    40
                }
            } else if ipv6.is_unique_local() {
                if shares_prefix(ipv6, local_ipv6) {
                    50
                } else {
                    30
                }
            } else {
                10
            }
        }
        IpAddr::V4(_) => 20,
    }
}

/// Whether `addr` sits in the same /64 as any of `local_ipv6` - i.e. the peer
/// address belongs to a prefix this node is itself configured on, and is
/// therefore reachable without traversing a router.
///
/// /64 is the only prefix length worth checking: both the on-link prefixes a
/// Wi-Fi / Ethernet interface autoconfigures from a Router Advertisement and the
/// on-mesh prefixes carried in the Thread Network Data are /64.
///
/// Local link-local addresses are skipped: every link-local address shares the
/// `fe80::/64` prefix, so matching against them would promote every peer
/// link-local address into a tier it does not belong to (and link-local is
/// already the top tier anyway).
fn shares_prefix(addr: &Ipv6Addr, local_ipv6: &[Ipv6Addr]) -> bool {
    let prefix = &addr.octets()[..8];

    local_ipv6
        .iter()
        .any(|local| !local.is_unicast_link_local() && &local.octets()[..8] == prefix)
}

/// Check if an IPv6 address is global unicast (2000::/3)
fn is_ipv6_global_unicast(addr: &Ipv6Addr) -> bool {
    let segments = addr.segments();
    (segments[0] & 0xe000) == 0x2000
}

/// The commissionable instance id (the leading label, parsed as hex) of a
/// discovered instance, or `None` if the first label isn't a single hex id.
/// Used to dedup/exclude browse candidates by id.
pub(crate) fn commissionable_instance_id<I: ToLabelIter>(instance: &I) -> Option<u64> {
    let first = instance.iter_labels().find(|l| !l.is_empty())?;
    parse_hex_u64(core::str::from_utf8(first.as_slice()).ok()?)
}

/// The compressed fabric ID and node ID of a discovered operational instance
/// (`<fabric>-<node>`, both hex), or `None` if the first label isn't one.
pub(crate) fn operational_instance_ids<I: ToLabelIter>(instance: &I) -> Option<(u64, u64)> {
    let first = instance.iter_labels().find(|l| !l.is_empty())?;
    let (fabric, node) = core::str::from_utf8(first.as_slice())
        .ok()?
        .split_once('-')?;

    Some((parse_hex_u64(fabric)?, parse_hex_u64(node)?))
}

/// Parse a hex string as a `u64` (case-insensitive). `None` on empty/overflow/
/// non-hex input. Used to read the hex id label out of an mDNS instance name.
fn parse_hex_u64(s: &str) -> Option<u64> {
    // `from_str_radix` accepts a leading `+`/`-`; reject those so a malformed
    // label can't masquerade as a valid id.
    if s.bytes().all(|b| b.is_ascii_hexdigit()) {
        u64::from_str_radix(s, 16).ok()
    } else {
        None
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn a_fabric_without_a_noc_is_not_advertised() {
        let mut fabrics = crate::fabric::Fabrics::new();
        let fabric = fabrics.add_with_post_init(|_| Ok(())).unwrap();

        assert_eq!(MatterLocalService::for_fabric(fabric), None);
    }

    #[test]
    fn commissionable_filter_uses_the_right_discriminator_field() {
        // A QR carries the full 12-bit discriminator...
        let mut buf = [0; 128];
        let qr = unwrap!(
            QrPayload::parse("MT:-24J0AFN00KA064IJ3P0IXZB0DK5N1K8SQ1RYCU1-A40", &mut buf),
            "Failed to parse"
        );
        let filter = CommissionableFilter::for_qr_code(&qr);

        assert_eq!(filter.discriminator, Some(3840));
        assert_eq!(filter.short_discriminator, None);

        // ... while a manual pairing code only carries the upper 4 bits, which must
        // land in `short_discriminator` (0xF00 >> 8 == 15) and *not* in the
        // full-discriminator field, where it would match nothing.
        let manual = unwrap!(QrPayload::parse_pairing_code("34970112332"), "Failed");
        let filter = CommissionableFilter::for_pairing_code(&manual);

        assert_eq!(filter.short_discriminator, Some(15));
        assert_eq!(filter.discriminator, None);

        // Neither constrains vendor/product: a device may advertise an anonymized
        // Product ID of 0 during discovery.
        assert_eq!(filter.vendor_id, None);
        assert_eq!(filter.product_id, None);
    }

    /// The `SII` a LIT-capable device advertises follows its operating mode:
    /// none as a LIT, the slow poll in effect while it operates as a SIT; a
    /// SIT-only device and a non-ICD one advertise what they configured. An
    /// ICD with none configured advertises its slow poll, a non-ICD one
    /// nothing. Anything above one hour is advertised as one hour.
    #[test]
    fn sii_follows_the_icd_slow_poll() {
        use rs_matter_node_core::test_device::TEST_DEV_DET;

        let configured = BasicInfoConfig {
            sai: Some(300),
            sii: Some(300_000),
            ..TEST_DEV_DET
        };

        let mut buf = [0u8; 512];

        let mut sii = |dev_det: &BasicInfoConfig<'_>, icd| {
            let service = MatterLocalService::Commissioned {
                compressed_fabric_id: 1,
                node_id: 2,
            };
            let (service, _) =
                local_service_internal(&service, dev_det, 5540, icd, TcpCapability::None, &mut buf)
                    .unwrap();

            service
                .txt_kvs
                .clone()
                .find(|(k, _)| *k == "SII")
                .map(|(_, v)| v.parse::<u32>().unwrap())
        };

        let adv = |operating_mode, slow_poll_ms| {
            Some(IcdAdvertisement {
                active_threshold_ms: 5000,
                slow_poll_ms,
                operating_mode,
                idle_mode_duration_s: 300,
            })
        };

        let sit = Some(IcdOperatingMode::Sit);
        let lit = Some(IcdOperatingMode::Lit);

        assert_eq!(sii(&configured, adv(sit, 15_000)), Some(15_000));
        assert_eq!(sii(&configured, adv(sit, 5_000)), Some(5_000));
        assert_eq!(sii(&configured, adv(lit, 300_000)), None);
        assert_eq!(sii(&configured, adv(None, 15_000)), Some(300_000));
        assert_eq!(sii(&configured, None), Some(300_000));

        assert_eq!(sii(&TEST_DEV_DET, adv(None, 15_000)), Some(15_000));
        assert_eq!(sii(&TEST_DEV_DET, adv(sit, 15_000)), Some(15_000));
        assert_eq!(sii(&TEST_DEV_DET, adv(lit, 300_000)), None);
        assert_eq!(sii(&TEST_DEV_DET, None), None);

        let four_hours = BasicInfoConfig {
            sii: Some(4 * 3_600_000),
            ..TEST_DEV_DET
        };

        assert_eq!(sii(&four_hours, adv(lit, 4 * 3_600_000)), None);
        assert_eq!(sii(&four_hours, adv(sit, 15_000)), Some(15_000));
        assert_eq!(sii(&four_hours, adv(None, 15_000)), Some(3_600_000));
        assert_eq!(sii(&four_hours, None), Some(3_600_000));
        assert_eq!(
            sii(&TEST_DEV_DET, adv(None, 4 * 3_600_000)),
            Some(3_600_000)
        );
    }

    /// A handshake with a peer is seeded with its advertised intervals, except
    /// that one with a LIT ICD paces its idle retransmissions by the active
    /// interval (or the default one), whatever idle interval it advertises.
    #[test]
    fn peer_mrp_params_of_a_lit_icd_follow_its_active_interval() {
        let node = |sii, sai, long_idle| ResolvedNode {
            addrs: Vec::new(),
            tcp_capable: false,
            sii,
            sai,
            sat: Some(5000),
            long_idle,
        };

        let params = |node: ResolvedNode| {
            let params = node.peer_mrp_params();
            (params.sii, params.sai, params.sat)
        };

        assert_eq!(
            params(node(Some(1_800_000), Some(1000), false)),
            (Some(1_800_000), Some(1000), Some(5000))
        );
        assert_eq!(
            params(node(Some(1_800_000), Some(1000), true)),
            (Some(1000), Some(1000), Some(5000))
        );
        assert_eq!(
            params(node(None, None, true)),
            (Some(mrp::MRP_BASE_RETRY_INTERVAL_MS), None, Some(5000))
        );
        assert_eq!(params(node(None, None, false)), (None, None, Some(5000)));
    }

    /// An ICD advertises its Active Mode Threshold in the `SAT` key, on both
    /// services; a non-ICD device omits the key.
    #[test]
    fn sat_is_advertised_by_an_icd() {
        use rs_matter_node_core::test_device::TEST_DEV_DET;

        let mut buf = [0u8; 512];

        let mut sat = |service: MatterLocalService, active_threshold_ms: Option<u16>| {
            let icd = active_threshold_ms.map(|active_threshold_ms| IcdAdvertisement {
                active_threshold_ms,
                slow_poll_ms: 15_000,
                operating_mode: None,
                idle_mode_duration_s: 300,
            });

            let (service, _) = local_service_internal(
                &service,
                &TEST_DEV_DET,
                5540,
                icd,
                TcpCapability::None,
                &mut buf,
            )
            .unwrap();

            service
                .txt_kvs
                .clone()
                .find(|(k, _)| *k == "SAT")
                .map(|(_, v)| v.parse::<u16>().unwrap())
        };

        let commissioned = || MatterLocalService::Commissioned {
            compressed_fabric_id: 1,
            node_id: 2,
        };
        let commissionable = || MatterLocalService::Commissionable {
            id: 1,
            discriminator: 840,
            enhanced: false,
        };

        assert_eq!(sat(commissioned(), Some(5000)), Some(5000));
        assert_eq!(sat(commissionable(), Some(5000)), Some(5000));
        assert_eq!(sat(commissioned(), None), None);
        assert_eq!(sat(commissionable(), None), None);
    }

    /// The `DUMMY` filler only keeps an otherwise empty operational TXT record
    /// from being empty.
    #[test]
    fn dummy_txt_key_only_fills_an_empty_record() {
        use rs_matter_node_core::test_device::TEST_DEV_DET;

        let mut buf = [0u8; 512];

        let mut has_keys = |sai: Option<u32>, sii: Option<u32>, expected: &[&str]| {
            let dev_det = BasicInfoConfig {
                sai,
                sii,
                ..TEST_DEV_DET
            };

            let (service, _) = local_service_internal(
                &MatterLocalService::Commissioned {
                    compressed_fabric_id: 1,
                    node_id: 2,
                },
                &dev_det,
                5540,
                None,
                TcpCapability::None,
                &mut buf,
            )
            .unwrap();

            service
                .txt_kvs
                .clone()
                .map(|(k, _)| k)
                .eq(expected.iter().copied())
        };

        assert!(has_keys(Some(300), Some(5000), &["SAI", "SII"]));
        assert!(has_keys(None, None, &["DUMMY"]));
    }

    #[test]
    fn can_compute_short_discriminator() {
        let discriminator: u16 = 0b0000_1111_0000_0000;
        let short = compute_short_discriminator(discriminator);
        assert_eq!(short, 0b1111);

        let discriminator: u16 = 840;
        let short = compute_short_discriminator(discriminator);
        assert_eq!(short, 3);
    }

    // --- CommissionableFilter::matches_txt (AND over all non-None fields) ---

    #[test]
    fn matches_txt_empty_filter_matches_all() {
        let filter = CommissionableFilter::default();
        assert!(filter.matches_txt([("D", "1234"), ("VP", "65521+32768"), ("CM", "1")]));
        assert!(filter.matches_txt(core::iter::empty::<(&str, &str)>())); // even an empty advertisement
    }

    #[test]
    fn matches_txt_discriminator_and_short() {
        let filter = CommissionableFilter {
            discriminator: Some(1234),
            ..Default::default()
        };
        assert!(filter.matches_txt([("D", "1234")]));
        assert!(!filter.matches_txt([("D", "5678")]));

        // Short discriminator = top 4 bits of the 12-bit discriminator (840 -> 3).
        let filter = CommissionableFilter {
            short_discriminator: Some(3),
            ..Default::default()
        };
        assert!(filter.matches_txt([("D", "840")]));
        assert!(!filter.matches_txt([("D", "1024")])); // 0x400 -> short 4
    }

    #[test]
    fn matches_txt_vendor_product_and_combined() {
        let filter = CommissionableFilter {
            vendor_id: Some(0xFFF1),
            product_id: Some(0x8000),
            ..Default::default()
        };
        assert!(filter.matches_txt([("VP", "65521+32768")]));
        assert!(!filter.matches_txt([("VP", "65521+1")])); // wrong product
        assert!(!filter.matches_txt([("VP", "1+32768")])); // wrong vendor

        // All non-None fields must match (AND).
        let filter = CommissionableFilter {
            discriminator: Some(1234),
            vendor_id: Some(0xFFF1),
            ..Default::default()
        };
        assert!(filter.matches_txt([("D", "1234"), ("VP", "65521+1")]));
        assert!(!filter.matches_txt([("D", "1234"), ("VP", "1+1")]));
        assert!(!filter.matches_txt([("D", "9999"), ("VP", "65521+1")]));
    }

    #[test]
    fn matches_txt_device_type_and_commissioning_mode() {
        let filter = CommissionableFilter {
            device_type: Some(257),
            ..Default::default()
        };
        assert!(filter.matches_txt([("DT", "257")]));
        assert!(!filter.matches_txt([("DT", "256")]));

        let filter = CommissionableFilter {
            commissioning_mode_only: true,
            ..Default::default()
        };
        assert!(filter.matches_txt([("CM", "1")]));
        assert!(filter.matches_txt([("CM", "2")]));
        assert!(!filter.matches_txt([("CM", "0")]));
        assert!(!filter.matches_txt(core::iter::empty::<(&str, &str)>())); // no CM advertised -> not commissionable
    }

    // --- CommissionableFilter::service_type (most-selective subtype query) ---

    #[test]
    fn service_type_no_filter() {
        let filter = CommissionableFilter::default();
        let mut buf = String::<64>::new();

        filter.service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_matterc._udp");

        filter.service_type(&mut buf, true);
        assert_eq!(buf.as_str(), "_matterc._udp.local");
    }

    #[test]
    fn service_type_with_discriminator() {
        let filter = CommissionableFilter {
            discriminator: Some(1234),
            ..Default::default()
        };
        let mut buf = String::<64>::new();

        filter.service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_L1234._sub._matterc._udp");

        filter.service_type(&mut buf, true);
        assert_eq!(buf.as_str(), "_L1234._sub._matterc._udp.local");
    }

    #[test]
    fn service_type_with_short_discriminator() {
        let filter = CommissionableFilter {
            short_discriminator: Some(3),
            ..Default::default()
        };
        let mut buf = String::<64>::new();

        filter.service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_S3._sub._matterc._udp");
    }

    #[test]
    fn service_type_with_vendor_id() {
        let filter = CommissionableFilter {
            vendor_id: Some(0xFFF1),
            ..Default::default()
        };
        let mut buf = String::<64>::new();

        filter.service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_V65521._sub._matterc._udp");
    }

    #[test]
    fn service_type_with_device_type() {
        let filter = CommissionableFilter {
            device_type: Some(257),
            ..Default::default()
        };
        let mut buf = String::<64>::new();

        filter.service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_T257._sub._matterc._udp");
    }

    #[test]
    fn service_type_with_commissioning_mode_only() {
        let filter = CommissionableFilter {
            commissioning_mode_only: true,
            ..Default::default()
        };
        let mut buf = String::<64>::new();

        filter.service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_CM._sub._matterc._udp");
    }

    #[test]
    fn service_type_priority_order() {
        // discriminator > short_discriminator > vendor_id > device_type > CM
        let mut buf = String::<64>::new();

        CommissionableFilter {
            discriminator: Some(1234),
            short_discriminator: Some(3),
            vendor_id: Some(0xFFF1),
            device_type: Some(257),
            commissioning_mode_only: true,
            product_id: Some(0x8000),
        }
        .service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_L1234._sub._matterc._udp");

        CommissionableFilter {
            short_discriminator: Some(3),
            vendor_id: Some(0xFFF1),
            ..Default::default()
        }
        .service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_S3._sub._matterc._udp");

        CommissionableFilter {
            vendor_id: Some(0xFFF1),
            device_type: Some(257),
            ..Default::default()
        }
        .service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_V65521._sub._matterc._udp");

        CommissionableFilter {
            device_type: Some(257),
            commissioning_mode_only: true,
            ..Default::default()
        }
        .service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_T257._sub._matterc._udp");

        // Product ID alone is never a subtype (no VP subtype without vendor).
        CommissionableFilter {
            product_id: Some(0x8000),
            ..Default::default()
        }
        .service_type(&mut buf, false);
        assert_eq!(buf.as_str(), "_matterc._udp");
    }

    #[test]
    fn operational_browse_query_uses_the_fabric_subtype() {
        let query = MdnsBrowseQuery::Operational {
            compressed_fabric_id: Some(0xEADD_BAEB_88C4_1C26),
        };

        let mut buf = String::new();
        query.service_type(&mut buf, true);
        assert_eq!(buf.as_str(), "_IEADDBAEB88C41C26._sub._matter._tcp.local");
        assert_eq!(query.base_service_type(), "_matter._tcp");
    }

    #[test]
    fn operational_browse_of_every_fabric_uses_no_subtype() {
        let query = MdnsBrowseQuery::Operational {
            compressed_fabric_id: None,
        };

        let mut buf = String::new();
        query.service_type(&mut buf, true);
        assert_eq!(buf.as_str(), "_matter._tcp.local");
    }

    #[test]
    fn operational_instance_ids_parse() {
        assert_eq!(
            operational_instance_ids(&DottedName(
                "EADDBAEB88C41C26-000000000001B66B._matter._tcp.local"
            )),
            Some((0xEADD_BAEB_88C4_1C26, 0x1B66B))
        );
        assert_eq!(
            operational_instance_ids(&DottedName("000000000001B66B._matterc._udp.local")),
            None
        );
        assert_eq!(
            operational_instance_ids(&DottedName("XYZ-1._matter._tcp.local")),
            None
        );
    }

    // --- small helpers ---

    #[test]
    fn commissioning_mode_from_txt_value() {
        assert_eq!(
            CommissioningMode::from_txt_value("0"),
            CommissioningMode::Disabled
        );
        assert_eq!(
            CommissioningMode::from_txt_value("1"),
            CommissioningMode::Basic
        );
        assert_eq!(
            CommissioningMode::from_txt_value("2"),
            CommissioningMode::Enhanced
        );
        assert_eq!(
            CommissioningMode::from_txt_value("x"),
            CommissioningMode::Disabled
        );

        assert!(!CommissioningMode::Disabled.is_commissionable());
        assert!(CommissioningMode::Basic.is_commissionable());
        assert!(CommissioningMode::Enhanced.is_commissionable());
    }

    #[test]
    fn score_ip_address_priority_order() {
        let link_local = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let ula = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        let global = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let ipv4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc0a8, 1));

        // Link-local first: an answer received over (link-scoped) mDNS proves the
        // peer is on the link. Global unicast outranks unique local, matching how
        // the CHIP SDK orders the same advertisement.
        assert!(score_ip_address(&link_local) > score_ip_address(&global));
        assert!(score_ip_address(&global) > score_ip_address(&ula));
        assert!(score_ip_address(&ula) > score_ip_address(&ipv4));
        assert!(score_ip_address(&ipv4) > score_ip_address(&mapped));
    }

    /// A peer address on a prefix the node is itself configured on is reachable
    /// without a router, so it outranks one of the same kind that is not - but
    /// never outranks link-local.
    #[test]
    fn score_ip_address_prefers_on_link_prefixes() {
        let local = [
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xaa),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0xaa),
            Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 0xaa),
        ];

        let on_link_gua = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0xbb));
        let off_link_gua = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 9, 0, 0, 0, 0xbb));
        let on_link_ula = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 0xbb));
        let off_link_ula = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 9, 0, 0, 0, 0xbb));
        let link_local = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xbb));

        assert!(
            score_ip_address_on_link(&on_link_gua, &local)
                > score_ip_address_on_link(&off_link_gua, &local)
        );
        assert!(
            score_ip_address_on_link(&on_link_ula, &local)
                > score_ip_address_on_link(&off_link_ula, &local)
        );
        // On-link ULA still ranks under any GUA that is also on-link.
        assert!(
            score_ip_address_on_link(&on_link_gua, &local)
                > score_ip_address_on_link(&on_link_ula, &local)
        );
        assert!(
            score_ip_address_on_link(&link_local, &local)
                > score_ip_address_on_link(&on_link_gua, &local)
        );

        // Every link-local address shares the `fe80::/64` prefix, so the local
        // link-local address must not promote an off-link peer ULA/GUA.
        assert_eq!(
            score_ip_address_on_link(&off_link_gua, &local),
            score_ip_address(&off_link_gua)
        );
    }

    /// The candidate list stays sorted by descending score, deduped, and bounded
    /// to [`MAX_RESOLVE_CANDIDATES`], whatever that is configured to.
    #[test]
    fn merge_resolve_candidate_ranks_dedups_and_bounds() {
        /// A candidate with an explicit score and a distinct address.
        fn candidate(n: u16, score: u8) -> ResolvedAddr {
            ResolvedAddr {
                ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)),
                scope_id: 0,
                score,
            }
        }

        let mut addrs = Vec::new();

        // Deposited worst-first; the list still comes out best-first, and stops
        // accepting once full.
        for i in 0..MAX_RESOLVE_CANDIDATES {
            let accepted = merge_resolve_candidate(&mut addrs, candidate(i as u16, i as u8 + 1));
            assert!(accepted);
        }

        assert_eq!(addrs.len(), MAX_RESOLVE_CANDIDATES);
        assert!(addrs.windows(2).all(|w| w[0].score > w[1].score));

        // A duplicate address is dropped, whatever it scores.
        let dup = ResolvedAddr {
            score: u8::MAX,
            ..addrs[addrs.len() - 1]
        };
        assert!(!merge_resolve_candidate(&mut addrs, dup));
        assert_eq!(addrs.len(), MAX_RESOLVE_CANDIDATES);

        // The list is full and this one scores below everything in it, so it is
        // dropped rather than evicting a better candidate.
        let worst = *addrs.last().unwrap();
        assert!(!merge_resolve_candidate(&mut addrs, candidate(0xfffe, 0)));
        assert_eq!(*addrs.last().unwrap(), worst);

        // A better candidate takes the top slot and evicts the worst one.
        assert!(merge_resolve_candidate(
            &mut addrs,
            candidate(0xffff, u8::MAX)
        ));
        assert_eq!(addrs.len(), MAX_RESOLVE_CANDIDATES);
        assert_eq!(addrs[0].score, u8::MAX);
        assert!(!addrs.contains(&worst));
        assert!(addrs.windows(2).all(|w| w[0].score > w[1].score));
    }

    #[test]
    fn is_ipv6_global_unicast_correct() {
        assert!(is_ipv6_global_unicast(&Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, 1
        )));
        assert!(is_ipv6_global_unicast(&Ipv6Addr::new(
            0x3fff, 0xffff, 0, 0, 0, 0, 0, 1
        )));
        assert!(!is_ipv6_global_unicast(&Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        )));
        assert!(!is_ipv6_global_unicast(&Ipv6Addr::new(
            0xfc00, 0, 0, 0, 0, 0, 0, 1
        )));
    }
}
