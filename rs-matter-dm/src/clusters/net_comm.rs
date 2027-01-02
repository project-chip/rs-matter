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

//! This module contains the implementation of the Network Commissioning cluster and its handler.

use core::fmt::{self, Debug};
use core::future::{ready, Future};
use core::ops::ControlFlow;

use crate::dm::clusters::gen_comm::{self, CommPolicy, GenCommHandler};
use crate::dm::clusters::wifi_diag::WirelessDiag;
use crate::dm::clusters::{thread_diag, wifi_diag};
use crate::dm::endpoints::ROOT_ENDPOINT_ID;
use crate::dm::networks::wireless::{
    connect_with_retries, WirelessMgr, CONNECT_NETWORK_DELAYS_MS, MAX_CREDS_SIZE,
    MAX_WIRELESS_NETWORK_ID_LEN,
};
use crate::dm::networks::NetChangeNotif;
use crate::dm::{
    ArrayAttributeRead, Cluster, Dataver, EndptId, HandlerContext, InvokeContext, LifecycleOp,
    Metadata, ReadContext, RunError, RunErrorCode, WriteContext,
};
use crate::dm::{DmError, DmErrorCode};
use crate::im::EventPriority;
use crate::im::ImStatusErrorCode;
use crate::persist::{KvBlobStoreAccess, Persist};
use crate::tlv::{
    Nullable, NullableBuilder, Octets, OctetsBuilder, TLVBuilder, TLVBuilderParent, TLVTag,
    TLVWrite, ToTLVArrayBuilder, ToTLVBuilder,
};
use crate::utils::sync::blocking::Mutex;
use crate::utils::sync::{MaybeSend, MaybeSendSync, Notification};
use crate::{with, Matter};
use rs_matter_node::Transaction as _;

// Only for the bridge to the legacy `Error` below
use crate::error::ErrorCode;

pub use crate::dm::clusters::decl::network_commissioning::*;
pub use rs_matter_node_core::networks::{
    load_networks, remove_networks, store_networks, DummyNetworks, NetworkType, Networks,
    NetworksError, NetworksErrorCode, WirelessCreds,
};

/// The space left free after the last scan result, for the closing TLVs of
/// the `ScanNetworksResponse` and of the invoke response around it
const SCAN_RESPONSE_TLV_RESERVE_SIZE: usize = 16;

/// The longest operational dataset that `AddOrUpdateThreadNetwork` takes
const MAX_DATASET_LEN: usize = 254;

/// Return an instance of the Network Commissioning cluster meta-data for the given network type.
pub const fn cluster(net_type: NetworkType) -> Cluster<'static> {
    match net_type {
        NetworkType::Ethernet => FULL_CLUSTER
            .with_features(Feature::ETHERNET_NETWORK_INTERFACE.bits())
            .with_attrs(with!(required))
            .with_cmds(with!()),
        NetworkType::Wifi => FULL_CLUSTER
            .with_features(Feature::WI_FI_NETWORK_INTERFACE.bits())
            .with_attrs(with!(required; AttributeId::ScanMaxTimeSeconds | AttributeId::ConnectMaxTimeSeconds | AttributeId::SupportedWiFiBands))
            .with_cmds(with!(CommandId::AddOrUpdateWiFiNetwork | CommandId::ScanNetworks | CommandId::RemoveNetwork | CommandId::ConnectNetwork | CommandId::ReorderNetwork)),
        NetworkType::Thread => FULL_CLUSTER
            .with_features(Feature::THREAD_NETWORK_INTERFACE.bits())
            .with_attrs(with!(required; AttributeId::ScanMaxTimeSeconds | AttributeId::ConnectMaxTimeSeconds | AttributeId::ThreadVersion | AttributeId::SupportedThreadFeatures))
            .with_cmds(with!(CommandId::AddOrUpdateThreadNetwork | CommandId::ScanNetworks | CommandId::RemoveNetwork | CommandId::ConnectNetwork | CommandId::ReorderNetwork)),
    }
}

/// Read one entry of the `Networks` attribute into the given builder.
///
/// `connected` is not something the `Networks` store can answer - it is the
/// network *controller* that knows which network is currently up - so it is
/// supplied by the caller (see `NetCommHandler::networks`) rather than carried
/// alongside the network ID.
fn network_read_into<P: TLVBuilderParent>(
    network_id: &[u8],
    connected: bool,
    builder: NetworkInfoStructBuilder<P>,
) -> Result<P, DmError> {
    // The Wi-Fi per-device-credentials feature is not supported, so there are
    // no identifiers to report.
    Ok(builder
        .network_id(Octets::new(network_id))?
        .connected(connected)?
        .network_identifier(None)?
        .client_identifier(None)?
        .end()?)
}

/// Network scan information as returned by the `NetCtl::scan` method
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NetworkScanInfo<'a> {
    /// WiFi network scan information when the network type is `NetworkType::Wifi`
    Wifi {
        security: WiFiSecurityBitmap,
        ssid: &'a [u8],
        bssid: &'a [u8],
        channel: u16,
        band: WiFiBandEnum,
        rssi: i8,
    },
    /// Thread network scan information when the network type is `NetworkType::Thread`
    Thread {
        pan_id: u16,
        ext_pan_id: u64,
        network_name: &'a str,
        channel: u16,
        version: u8,
        ext_addr: &'a [u8],
        rssi: i8,
        lqi: u8,
    },
}

impl NetworkScanInfo<'_> {
    /// Read the network scan information into the given `NetworkScanInfoStructBuilder`.
    /// If the network type is not `NetworkType::Wifi`, this method will panic.
    pub fn wifi_read_into<P: TLVBuilderParent>(
        &self,
        builder: WiFiInterfaceScanResultStructBuilder<P>,
    ) -> Result<P, DmError> {
        let NetworkScanInfo::Wifi {
            security,
            ssid,
            bssid,
            channel,
            band,
            rssi,
        } = self
        else {
            panic!("Wifi scan info expected");
        };

        Ok(builder
            .security(*security)?
            .ssid(Octets::new(ssid))?
            .bssid(Octets::new(bssid))?
            .channel(*channel)?
            .wi_fi_band(*band)?
            .rssi(*rssi)?
            .end()?)
    }

    /// Read the network scan information into the given `ThreadInterfaceScanResultStructBuilder`.
    /// If the network type is not `NetworkType::Thread`, this method will panic.
    pub fn thread_read_into<P: TLVBuilderParent>(
        &self,
        builder: ThreadInterfaceScanResultStructBuilder<P>,
    ) -> Result<P, DmError> {
        let NetworkScanInfo::Thread {
            pan_id,
            ext_pan_id: extended_pan_id,
            network_name,
            channel,
            version,
            ext_addr,
            rssi,
            lqi,
        } = self
        else {
            panic!("Thread scan info expected");
        };

        Ok(builder
            .pan_id(*pan_id)?
            .extended_pan_id(*extended_pan_id)?
            .network_name(network_name)?
            .channel(*channel)?
            .version(*version)?
            .extended_address(Octets::new(ext_addr))?
            .rssi(*rssi)?
            .lqi(*lqi)?
            .end()?)
    }
}

rs_matter_utils::error_type!(
    /// The error of a network controller: of [`NetCtl`], [`NetCtlStatus`] and [`WirelessDiag`].
    pub NetCtlError, NetCtlErrorCode
);

/// The errors of a network controller.
///
/// `ScanNetworks` and `ConnectNetwork` are answered with a networking status for each,
/// unless noted otherwise. All else, e.g. reading an attribute, fails with `FAILURE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NetCtlErrorCode {
    /// The network is not in range.
    NetworkNotFound,
    /// The network uses a security type that the interface does not support.
    UnsupportedSecurity,
    /// The network did not accept the credentials.
    AuthFailure,
    /// The network is there, but connecting to it failed or took too long.
    OtherConnectionFailure,
    /// The interface connected, but got no IP address.
    IpBindFailed,
    /// The interface connected, but IPv6 does not work on it.
    IpV6Failed,
    /// The interface cannot scan or connect at the moment, e.g. because the node
    /// is being commissioned over Bluetooth, and cannot do both at once.
    ///
    /// Always answered with the IM status `BUSY`.
    Busy,
    /// The interface does not support the operation, e.g. it cannot be disabled.
    ///
    /// Always answered with the IM status `INVALID_ACTION`.
    Unsupported,
    /// Anything else, e.g. the platform reported an error, or the credentials are
    /// of another network type.
    Other,
}

// TODO: Remove this bridge once `rs-matter-stack` no longer uses the legacy `Error`
impl From<NetCtlErrorCode> for ErrorCode {
    fn from(code: NetCtlErrorCode) -> Self {
        match code {
            NetCtlErrorCode::Busy => Self::Busy,
            _ => Self::NoNetworkInterface,
        }
    }
}

// The networks that a controller is given come from the store, so credentials that it cannot
// use are not a failure of the network. With `alloc` and `backtrace`, the error is kept as
// the source.
rs_matter_utils::error_from!(NetworksError => NetCtlError, |err| err.convert(NetCtlErrorCode::Other).into());

/// For the controllers that talk to a daemon over D-Bus. What the daemon refuses with a
/// meaning of its own, e.g. a wrong password, has to be handled before. With `alloc` and
/// `backtrace`, the error is kept as the source.
#[cfg(feature = "zbus")]
macro_rules! zbus_error_from {
    ($($err:ty),+) => {
        $(
            impl From<$err> for NetCtlError {
                rs_matter_utils::__error_track_caller! {
                    fn from(err: $err) -> Self {
                        crate::utils::error::Error2::new_with_source(NetCtlErrorCode::Other, err)
                            .into()
                    }
                }
            }
        )+
    };
}

#[cfg(feature = "zbus")]
zbus_error_from!(zbus::Error, zbus::zvariant::Error, zbus::fdo::Error);

/// Mapping of the results of the network operations to their status codes
pub trait NetworkCommissioningStatusMap: Sized {
    /// Map the result of a network storage operation to a `NetworkCommissioningStatusEnum` if the operation
    /// failed, or return the index of the network if it succeeded.
    fn map<T>(
        result: Result<T, NetworksError>,
    ) -> Result<(NetworkCommissioningStatusEnum, Option<i32>, Option<T>), DmError>;

    /// Map the result of a network storage operation to a `NetworkCommissioningStatusEnum` and error code  if the operation
    /// failed, or return the index of the network if it succeeded.
    fn map_status<T>(
        result: &Result<T, NetworksError>,
    ) -> Option<(NetworkCommissioningStatusEnum, Option<i32>)>;

    /// Map the result of a network IO operation to a `NetworkCommissioningStatusEnum` if the operation
    /// failed, or return the index of the network if it succeeded.
    fn map_ctl<T>(
        result: Result<T, NetCtlError>,
    ) -> Result<(NetworkCommissioningStatusEnum, Option<i32>, Option<T>), DmError>;

    /// Map the result of a network IO operation to a `NetworkCommissioningStatusEnum` and error code  if the operation
    /// failed, or return the index of the network if it succeeded.
    fn map_ctl_status<T>(
        result: &Result<T, NetCtlError>,
    ) -> Option<(NetworkCommissioningStatusEnum, Option<i32>)>;

    /// Read the networking status and the provided optional index into the given `NetworkConfigResponseBuilder`.
    fn read_into<P: TLVBuilderParent>(
        &self,
        index: Option<u8>,
        builder: NetworkConfigResponseBuilder<P>,
    ) -> Result<P, DmError>;
}

/// The status code that the cluster answers a failure of the stored networks
/// with, or `None` for a failure that is answered with an IM status.
fn networks_status(code: NetworksErrorCode) -> Option<NetworkCommissioningStatusEnum> {
    match code {
        NetworksErrorCode::NetworkIdNotFound => {
            Some(NetworkCommissioningStatusEnum::NetworkIDNotFound)
        }
        NetworksErrorCode::DuplicateNetworkId => {
            Some(NetworkCommissioningStatusEnum::DuplicateNetworkID)
        }
        NetworksErrorCode::OutOfRange => Some(NetworkCommissioningStatusEnum::OutOfRange),
        // Credentials that `AddOrUpdate*Network` cannot take, e.g. a Thread
        // dataset without a network key
        NetworksErrorCode::InvalidValue => Some(NetworkCommissioningStatusEnum::OutOfRange),
        NetworksErrorCode::BoundsExceeded => Some(NetworkCommissioningStatusEnum::BoundsExceeded),
        _ => None,
    }
}

/// Check the fields of `AddOrUpdateWiFiNetwork`: an SSID of 1 to 32 bytes, and
/// credentials of a length that a Wi-Fi security type uses.
///
/// Fails with `ConstraintError` if they are not.
fn check_wifi_creds(ssid: &[u8], pass: &[u8]) -> Result<(), DmError> {
    let pass_valid = match pass.len() {
        // Open, a WEP-64 passphrase, or a WPA passphrase. The latter covers the
        // lengths of the other WEP passphrases and keys too
        0 | 5 | 8..=63 => true,
        // A WPA key in hexadecimal
        64 => pass.iter().all(u8::is_ascii_hexdigit),
        _ => false,
    };

    if (1..=32).contains(&ssid.len()) && pass_valid {
        Ok(())
    } else {
        Err(ImStatusErrorCode::ConstraintError.into())
    }
}

/// The status code that the cluster answers `err` with, or `err` as a `DmError`,
/// for a failure that is answered with an IM status.
// Not inlined: `NetworkCommissioningStatusEnum::map` is generic, so it is
// copied for each command that calls it, and this would be copied too.
#[inline(never)]
fn networks_failure(err: NetworksError) -> Result<NetworkCommissioningStatusEnum, DmError> {
    match networks_status(err.code()) {
        Some(status) => Ok(status),
        None => Err(err.into()),
    }
}

/// The status code that the cluster answers a failure of the network controller
/// with, or `None` for a failure that is answered with an IM status.
fn net_ctl_status(code: NetCtlErrorCode) -> Option<NetworkCommissioningStatusEnum> {
    Some(match code {
        NetCtlErrorCode::NetworkNotFound => NetworkCommissioningStatusEnum::NetworkNotFound,
        NetCtlErrorCode::UnsupportedSecurity => NetworkCommissioningStatusEnum::UnsupportedSecurity,
        NetCtlErrorCode::AuthFailure => NetworkCommissioningStatusEnum::AuthFailure,
        NetCtlErrorCode::OtherConnectionFailure => {
            NetworkCommissioningStatusEnum::OtherConnectionFailure
        }
        NetCtlErrorCode::IpBindFailed => NetworkCommissioningStatusEnum::IPBindFailed,
        NetCtlErrorCode::IpV6Failed => NetworkCommissioningStatusEnum::IPV6Failed,
        NetCtlErrorCode::Other => NetworkCommissioningStatusEnum::UnknownError,
        NetCtlErrorCode::Busy | NetCtlErrorCode::Unsupported => return None,
    })
}

/// `err` as the IM status to answer with, where no networking status can be given.
///
/// Not a `From`, because `ScanNetworks` and `ConnectNetwork` have to answer with the
/// networking status if there is one. See [`net_ctl_failure`].
fn net_ctl_im_failure(err: NetCtlError) -> DmError {
    let status = match err.code() {
        NetCtlErrorCode::Busy => ImStatusErrorCode::Busy,
        NetCtlErrorCode::Unsupported => ImStatusErrorCode::InvalidAction,
        _ => ImStatusErrorCode::Failure,
    };

    err.convert(DmErrorCode::Status(status)).into()
}

/// As [`networks_failure`], for the network controller.
#[inline(never)]
fn net_ctl_failure(err: NetCtlError) -> Result<NetworkCommissioningStatusEnum, DmError> {
    match net_ctl_status(err.code()) {
        Some(status) => Ok(status),
        None => Err(net_ctl_im_failure(err)),
    }
}

impl NetworkCommissioningStatusMap for NetworkCommissioningStatusEnum {
    /// Map the result of a network storage operation to a `NetworkCommissioningStatusEnum` if the operation
    /// failed, or return the index of the network if it succeeded.
    fn map<T>(
        result: Result<T, NetworksError>,
    ) -> Result<(NetworkCommissioningStatusEnum, Option<i32>, Option<T>), DmError> {
        match result {
            Ok(value) => Ok((NetworkCommissioningStatusEnum::Success, None, Some(value))),
            Err(err) => networks_failure(err).map(|status| (status, None, None)),
        }
    }

    /// Map the result of a network storage operation to a `NetworkCommissioningStatusEnum` and error code  if the operation
    /// failed, or return the index of the network if it succeeded.
    fn map_status<T>(
        result: &Result<T, NetworksError>,
    ) -> Option<(NetworkCommissioningStatusEnum, Option<i32>)> {
        match result {
            Ok(_) => Some((NetworkCommissioningStatusEnum::Success, None)),
            Err(err) => networks_status(err.code()).map(|status| (status, None)),
        }
    }

    /// Map the result of a network IO operation to a `NetworkCommissioningStatusEnum` if the operation
    /// failed, or return the index of the network if it succeeded.
    fn map_ctl<T>(
        result: Result<T, NetCtlError>,
    ) -> Result<(NetworkCommissioningStatusEnum, Option<i32>, Option<T>), DmError> {
        match result {
            Ok(value) => Ok((NetworkCommissioningStatusEnum::Success, None, Some(value))),
            Err(err) => net_ctl_failure(err).map(|status| (status, None, None)),
        }
    }

    /// Map the result of a network IO operation to a `NetworkCommissioningStatusEnum` and error code  if the operation
    /// failed, or return the index of the network if it succeeded.
    fn map_ctl_status<T>(
        result: &Result<T, NetCtlError>,
    ) -> Option<(NetworkCommissioningStatusEnum, Option<i32>)> {
        match result {
            Ok(_) => Some((NetworkCommissioningStatusEnum::Success, None)),
            Err(err) => net_ctl_status(err.code()).map(|status| (status, None)),
        }
    }

    /// Read the networking status and the provided optional index into the given `NetworkConfigResponseBuilder`.
    fn read_into<P: TLVBuilderParent>(
        &self,
        index: Option<u8>,
        builder: NetworkConfigResponseBuilder<P>,
    ) -> Result<P, DmError> {
        // `ClientIdentity` / `PossessionSignature` are left out for the same
        // reason as in `network_read_into`
        Ok(builder
            .networking_status(*self)?
            .debug_text(None)?
            .network_index(index)?
            .client_identity(None)?
            .possession_signature(None)?
            .end()?)
    }
}

/// Trait for managing network connectivity
pub trait NetCtl: MaybeSendSync {
    /// Return the network type of the implementation
    fn net_type(&self) -> NetworkType;

    /// Whether the Network Commissioning handler may connect to saved networks in the
    /// background. The handler checks this once when it starts.
    ///
    /// Defaults to `true` for wireless interfaces and `false` for Ethernet. Controllers
    /// that only defer connections (e.g. during BLE-only commissioning) must return
    /// `false` so only an explicit `ConnectNetwork` command requests a handoff.
    /// Wrappers should forward this method to the underlying controller.
    fn supports_background_connect(&self) -> bool {
        self.net_type() != NetworkType::Ethernet
    }

    /// Return the maximum time in seconds for connecting to a network with `ConnectNetwork`,
    /// retries included
    ///
    /// Default implementation returns 30 seconds
    fn connect_max_time_seconds(&self) -> u8 {
        30
    }

    /// Return the maximum time in seconds for scanning for networks
    ///
    /// Default implementation returns 30 seconds
    fn scan_max_time_seconds(&self) -> u8 {
        30
    }

    /// Call the provided function for each supported WiFi band, until it returns
    /// `ControlFlow::Break`
    ///
    /// Default implementation returns 2.4GHz band only
    ///
    /// NOTE: This method is only relevant when `net_type` is `NetworkType::Wifi`
    fn supported_wifi_bands<F>(&self, mut f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(WiFiBandEnum) -> ControlFlow<()>,
    {
        let _ = f(WiFiBandEnum::V2G4);

        Ok(())
    }

    /// Return the supported Thread features for the implementation
    ///
    /// Default implementation returns an empty bitmap
    ///
    /// NOTE: This method is only relevant when `net_type` is `NetworkType::Thread`
    fn supported_thread_features(&self) -> ThreadCapabilitiesBitmap {
        ThreadCapabilitiesBitmap::empty()
    }

    /// Return the Thread version for the implementation
    ///
    /// Default implementation returns 4 (Thread 1.3.0)
    ///
    /// NOTE: This method is only relevant when `net_type` is `NetworkType::Thread`
    fn thread_version(&self) -> u16 {
        4
    }

    /// Enable or disable the network interface (the `InterfaceEnabled` attribute)
    ///
    /// `true` asks the owner of the radio to bring the interface up now, if it is not up yet.
    /// `false` tells it that the interface is no longer used, so it may bring the radio down.
    ///
    /// Default implementation accepts `true` and refuses `false` with
    /// `NetCtlErrorCode::Unsupported`, i.e. the interface cannot be disabled.
    fn set_enabled(&self, enabled: bool) -> Result<(), NetCtlError> {
        if enabled {
            Ok(())
        } else {
            Err(NetCtlErrorCode::Unsupported.into())
        }
    }

    /// Scan for networks and call the provided function for each network found
    ///
    /// Once the function returns `ControlFlow::Break`, the scan has to end, with `Ok(())`.
    ///
    /// The networks should be reported in decreasing RSSI order (decreasing LQI order for Thread),
    /// because the `ScanNetworks` command keeps only the first ones that fit in its response.
    ///
    /// For `NetworkType::Ethernet` this method should always fail with an error.
    fn scan<F>(
        &self,
        network: Option<&[u8]>,
        f: F,
    ) -> impl Future<Output = Result<(), NetCtlError>> + MaybeSend
    where
        F: FnMut(&NetworkScanInfo) -> ControlFlow<()> + MaybeSend;

    /// Connect to the network with the given credentials
    ///
    /// This is a single attempt: the caller retries a failed one (see `connect_with_retries`), so
    /// the implementation needs no retries of its own. It should still end in a bounded time.
    /// `ConnectNetwork` also cancels an attempt still running after `connect_max_time_seconds`,
    /// so the implementation has to be cancel-safe.
    ///
    /// For `NetworkType::Ethernet` this method should always fail with an error.
    fn connect(
        &self,
        creds: &WirelessCreds,
    ) -> impl Future<Output = Result<(), NetCtlError>> + MaybeSend;
}

impl<T> NetCtl for &T
where
    T: NetCtl,
{
    fn net_type(&self) -> NetworkType {
        (*self).net_type()
    }

    fn supports_background_connect(&self) -> bool {
        (*self).supports_background_connect()
    }

    fn connect_max_time_seconds(&self) -> u8 {
        (*self).connect_max_time_seconds()
    }

    fn scan_max_time_seconds(&self) -> u8 {
        (*self).scan_max_time_seconds()
    }

    fn supported_wifi_bands<F>(&self, f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(WiFiBandEnum) -> ControlFlow<()>,
    {
        (*self).supported_wifi_bands(f)
    }

    fn supported_thread_features(&self) -> ThreadCapabilitiesBitmap {
        (*self).supported_thread_features()
    }

    fn thread_version(&self) -> u16 {
        (*self).thread_version()
    }

    fn set_enabled(&self, enabled: bool) -> Result<(), NetCtlError> {
        (*self).set_enabled(enabled)
    }

    fn scan<F>(&self, network: Option<&[u8]>, f: F) -> impl Future<Output = Result<(), NetCtlError>>
    where
        F: FnMut(&NetworkScanInfo) -> ControlFlow<()> + MaybeSend,
    {
        (*self).scan(network, f)
    }

    fn connect(&self, creds: &WirelessCreds<'_>) -> impl Future<Output = Result<(), NetCtlError>> {
        (*self).connect(creds)
    }
}

/// Trait for providing the status of the last `scan` / `connect` operation
pub trait NetCtlStatus {
    /// Return the networking status of the last scan or connect operation
    ///
    /// For `NetworkType::Ethernet` this method should always return `Ok(None)`
    fn last_networking_status(&self)
        -> Result<Option<NetworkCommissioningStatusEnum>, NetCtlError>;

    /// Return the network ID of the last connect operation
    ///
    /// For `NetworkType::Ethernet` this method should always return `Ok(None)`
    fn last_network_id<F, R>(&self, f: F) -> Result<R, NetCtlError>
    where
        F: FnOnce(Option<&[u8]>) -> R;

    /// Return the error value of the last connect operation
    ///
    /// For `NetworkType::Ethernet` this method should always return `Ok(None)`
    fn last_connect_error_value(&self) -> Result<Option<i32>, NetCtlError>;
}

impl<T> NetCtlStatus for &T
where
    T: NetCtlStatus,
{
    fn last_networking_status(
        &self,
    ) -> Result<Option<NetworkCommissioningStatusEnum>, NetCtlError> {
        (*self).last_networking_status()
    }

    fn last_network_id<F, R>(&self, f: F) -> Result<R, NetCtlError>
    where
        F: FnOnce(Option<&[u8]>) -> R,
    {
        (*self).last_network_id(f)
    }

    fn last_connect_error_value(&self) -> Result<Option<i32>, NetCtlError> {
        (*self).last_connect_error_value()
    }
}

/// A `Networks` store behind a lock, notifying its waiters of every change.
pub(crate) struct NetworksCell<N> {
    state: Mutex<N>,
    changed: Notification,
}

impl<N> NetworksCell<N> {
    /// Create a new instance.
    pub(crate) const fn new(networks: N) -> Self {
        Self {
            state: Mutex::new(networks),
            changed: Notification::new(),
        }
    }
}

impl<N> NetworksCell<N>
where
    N: Networks,
{
    /// Run a closure with mutable access to the `Networks` implementation.
    ///
    /// Every change done through it is notified to the waiters of
    /// [`NetChangeNotif::wait_changed`].
    pub(crate) fn access<F: FnOnce(&mut dyn Networks) -> R, R>(&self, f: F) -> R {
        self.state.lock(|state| {
            let networks = state;

            let mut networks = NotifyingNetworks {
                networks: &mut *networks,
                changed: &self.changed,
            };

            f(&mut networks)
        })
    }
}

impl<N: MaybeSend> NetChangeNotif for NetworksCell<N> {
    fn wait_changed(&self) -> impl Future<Output = ()> {
        self.changed.wait()
    }
}

/// A wrapper around a `Networks` implementation that notifies on changes to the networks state.
struct NotifyingNetworks<'a> {
    networks: &'a mut dyn Networks,
    changed: &'a Notification,
}

impl Networks for NotifyingNetworks<'_> {
    fn max_networks(&self) -> Result<u8, NetworksError> {
        self.networks.max_networks()
    }

    fn networks(&self, f: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), NetworksError> {
        self.networks.networks(f)
    }

    fn creds(
        &self,
        network_id: &[u8],
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<u8, NetworksError> {
        self.networks.creds(network_id, f)
    }

    fn next_creds(
        &self,
        last_network_id: Option<&[u8]>,
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<bool, NetworksError> {
        self.networks.next_creds(last_network_id, f)
    }

    fn enabled(&self) -> Result<bool, NetworksError> {
        self.networks.enabled()
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), NetworksError> {
        self.networks.set_enabled(enabled)?;

        self.changed.notify();

        Ok(())
    }

    fn add_or_update(&mut self, creds: &WirelessCreds<'_>) -> Result<u8, NetworksError> {
        let index = self.networks.add_or_update(creds)?;

        self.changed.notify();

        Ok(index)
    }

    fn reorder(&mut self, index: u8, network_id: &[u8]) -> Result<u8, NetworksError> {
        let index = self.networks.reorder(index, network_id)?;

        self.changed.notify();

        Ok(index)
    }

    fn remove(&mut self, network_id: &[u8]) -> Result<u8, NetworksError> {
        let index = self.networks.remove(network_id)?;

        self.changed.notify();

        Ok(index)
    }

    fn managed(&self) -> Result<bool, NetworksError> {
        self.networks.managed()
    }

    fn set_managed(&mut self, managed: bool) -> Result<(), NetworksError> {
        self.networks.set_managed(managed)?;

        self.changed.notify();

        Ok(())
    }

    fn reset(&mut self) -> Result<(), NetworksError> {
        self.networks.reset()?;

        self.changed.notify();

        Ok(())
    }

    fn load(&mut self, data: &[u8]) -> Result<(), NetworksError> {
        self.networks.load(data)?;

        // As for every other mutator: `load` replaces the whole store state.
        // It is notably how the fail-safe expiry *reverts* staged network
        // changes (reloading the committed blob from the KV store) - without
        // the notification, a `WirelessMgr` parked on the store would sleep
        // through the revert and never reconcile connectivity with the
        // restored networks.
        self.changed.notify();

        Ok(())
    }

    fn save(&self, buf: &mut [u8]) -> Result<Option<usize>, NetworksError> {
        let len = self.networks.save(buf)?;

        Ok(len)
    }

    fn net_type(&self) -> Option<NetworkType> {
        self.networks.net_type()
    }
}

/// The system implementation of a handler for the Network Commissioning Matter cluster.
///
/// One instance per network interface: the primary interface on the root
/// endpoint, and each secondary interface on an endpoint of its own. An
/// instance owns the networks store of its interface - by value, or as a
/// `&mut` to a store living elsewhere - and persists it under its own KV key.
/// For a wireless interface, its `run` keeps the interface connected to one of
/// the stored networks once they are committed.
pub struct NetCommHandler<'a, N, T> {
    dataver: Dataver,
    matter: &'a Matter<'a>,
    comm_policy: &'a dyn CommPolicy,
    endpoint_id: EndptId,
    networks: NetworksCell<N>,
    networks_key: u16,
    net_ctl: T,
    /// Tells whether the node currently has a network up. Combined with the
    /// last-connected network ID from `NetCtlStatus`, this is what the
    /// `Connected` field of each `Networks` entry is derived from - the
    /// `Networks` store itself has no way of knowing.
    wireless_diag: &'a dyn WirelessDiag,
}

impl<'a, N, T> NetCommHandler<'a, N, T> {
    /// Create a new instance of `NetCommHandler`.
    ///
    /// # Arguments
    /// - `dataver`: The data version of the cluster instance.
    /// - `matter`: The node whose fail-safe the commands work under.
    /// - `comm_policy`: Tells whether the networks are removed with the last fabric.
    /// - `endpoint_id`: The endpoint of the cluster instance.
    /// - `networks`: The networks store of the network interface; a `&mut` to a
    ///   store living elsewhere works too.
    /// - `networks_key`: The KV key the networks store persists under; unique per instance.
    /// - `net_ctl`: The network controller of the network interface.
    /// - `wireless_diag`: Tells whether the network interface is connected.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        dataver: Dataver,
        matter: &'a Matter<'a>,
        comm_policy: &'a dyn CommPolicy,
        endpoint_id: EndptId,
        networks: N,
        networks_key: u16,
        net_ctl: T,
        wireless_diag: &'a dyn WirelessDiag,
    ) -> Self {
        Self {
            dataver,
            matter,
            comm_policy,
            endpoint_id,
            networks: NetworksCell::new(networks),
            networks_key,
            net_ctl,
            wireless_diag,
        }
    }

    /// Apply the `Breadcrumb` field of a Network Commissioning command.
    ///
    /// The field is optional, and only a command that *succeeded* may touch the
    /// `GeneralCommissioning::Breadcrumb` attribute - a failed command has to
    /// leave it exactly as it was.
    fn apply_breadcrumb(
        &self,
        ctx: &impl InvokeContext,
        status: NetworkCommissioningStatusEnum,
        breadcrumb: Option<u64>,
    ) -> Result<(), DmError> {
        if !matches!(status, NetworkCommissioningStatusEnum::Success) {
            return Ok(());
        }

        let Some(breadcrumb) = breadcrumb else {
            return Ok(());
        };

        let changed = ctx.transaction_id().with_state(self.matter, |state| {
            let changed = state.failsafe.breadcrumb() != breadcrumb;
            state.failsafe.set_breadcrumb(breadcrumb);

            Ok::<_, DmError>(changed)
        })?;

        // The attribute belongs to another cluster, so the change is not
        // covered by this cluster's own change notification
        if changed {
            ctx.notify_attr_changed(
                ROOT_ENDPOINT_ID,
                gen_comm::FULL_CLUSTER.id,
                gen_comm::AttributeId::Breadcrumb as _,
            );
        }

        Ok(())
    }

    /// Whether the `Networks` attribute currently has any entry.
    ///
    /// `LastNetworkingStatus`, `LastNetworkID` and `LastConnectErrorValue` all
    /// read as null while no network configurations exist, regardless of what
    /// happened before the last one was removed.
    fn has_networks(&self) -> Result<bool, DmError>
    where
        N: Networks,
    {
        self.networks.access(|networks| {
            let mut any = false;

            networks.networks(&mut |_| {
                any = true;

                // One is enough
                ControlFlow::Break(())
            })?;

            Ok(any)
        })
    }

    /// Load the committed networks from `kv`, and tell the controller whether
    /// the interface is enabled.
    fn reload<K>(&self, kv: K) -> Result<(), NetworksError>
    where
        N: Networks,
        T: NetCtl,
        K: KvBlobStoreAccess,
    {
        self.networks
            .access(|networks| load_networks(networks, self.networks_key, kv))?;

        self.apply_enabled()
    }

    /// Remove the networks, also from `kv`, and tell the controller whether the
    /// interface is enabled.
    fn remove_all<K>(&self, kv: K) -> Result<(), NetworksError>
    where
        N: Networks,
        T: NetCtl,
        K: KvBlobStoreAccess,
    {
        self.networks
            .access(|networks| remove_networks(networks, self.networks_key, kv))?;

        self.apply_enabled()
    }

    /// Tell the controller whether the interface is enabled, as recorded in the store.
    fn apply_enabled(&self) -> Result<(), NetworksError>
    where
        N: Networks,
        T: NetCtl,
    {
        let enabled = self.networks.access(|networks| networks.enabled())?;

        if let Err(e) = self.net_ctl.set_enabled(enabled) {
            warn!(
                "Failed to set the interface enabled to {}: {:?}",
                enabled, e
            );
        }

        Ok(())
    }

    /// Emit the `ConnectionStatus` event of the Wi-Fi or Thread Network
    /// Diagnostics cluster as the interface connected or lost its network, if
    /// the endpoint of this instance serves that cluster.
    fn emit_connection_status(&self, ctx: impl HandlerContext, connected: bool)
    where
        T: NetCtl,
    {
        // Same event data in both clusters: the status, with the same values
        let (cluster_id, event_id) = match self.net_ctl.net_type() {
            NetworkType::Wifi => (
                wifi_diag::FULL_CLUSTER.id,
                wifi_diag::EventId::ConnectionStatus as _,
            ),
            NetworkType::Thread => (
                thread_diag::FULL_CLUSTER.id,
                thread_diag::EventId::ConnectionStatus as _,
            ),
            NetworkType::Ethernet => return,
        };

        let served = ctx.metadata().access(|node| {
            node.endpoints
                .iter()
                .any(|e| e.id == self.endpoint_id && e.clusters.iter().any(|c| c.id == cluster_id))
        });

        if !served {
            return;
        }

        let status = if connected {
            wifi_diag::ConnectionStatusEnum::Connected
        } else {
            wifi_diag::ConnectionStatusEnum::NotConnected
        };

        // Not fatal; the Interaction Model logs a failure
        let _ = ctx.emit_u32_event(
            self.endpoint_id,
            cluster_id,
            event_id,
            EventPriority::Info,
            status as _,
        );
    }

    /// Adapt the handler instance to the generic `rs-matter` `AsyncHandler` trait
    pub const fn adapt(self) -> HandlerAsyncAdaptor<Self> {
        HandlerAsyncAdaptor(self)
    }
}

impl<N, T> ClusterAsyncHandler for NetCommHandler<'_, N, T>
where
    N: Networks,
    T: NetCtl + NetCtlStatus + WirelessDiag + NetChangeNotif,
{
    const CLUSTER: Cluster<'static> = cluster(NetworkType::Ethernet); // TODO

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn lifecycle(&self, ctx: impl HandlerContext, op: LifecycleOp) -> Result<(), DmError> {
        match op {
            LifecycleOp::Startup => Ok(self.reload(ctx.kv())?),
            LifecycleOp::FabricRemoval { .. }
                if !self.comm_policy.remove_networks_on_last_fabric()
                    || self.matter.has_fabrics() =>
            {
                Ok(())
            }
            LifecycleOp::FactoryReset | LifecycleOp::FabricRemoval { .. } => {
                self.remove_all(ctx.kv())?;

                ctx.notify_cluster_changed(self.endpoint_id, FULL_CLUSTER.id);

                Ok(())
            }
            LifecycleOp::FailSafeCommit => Ok(self.networks.access(|networks| {
                networks.set_managed(true)?;

                store_networks(networks, self.networks_key, ctx.kv())
            })?),
            LifecycleOp::FailSafeExpiry => {
                self.reload(ctx.kv())?;

                ctx.notify_cluster_changed(self.endpoint_id, FULL_CLUSTER.id);

                Ok(())
            }
        }
    }

    async fn run(&self, ctx: impl HandlerContext) -> Result<(), RunError> {
        if !self.net_ctl.supports_background_connect() {
            // Wired interfaces and controllers that defer connections need no manager.
            return core::future::pending().await;
        }

        // The interface starts out not connected
        let mut connected = false;
        let on_connection = |now: bool| {
            if connected != now {
                connected = now;
                self.emit_connection_status(&ctx, now);
            }
        };

        let mut buf = [0u8; MAX_CREDS_SIZE];

        WirelessMgr::new(&self.networks, &self.net_ctl, &mut buf, on_connection)
            .run()
            .await
            .map_err(|e| {
                error!("The connection manager failed: {:?}", e);

                e.convert(RunErrorCode::Failed).into()
            })
    }

    fn max_networks(&self, _ctx: impl ReadContext) -> impl Future<Output = Result<u8, DmError>> {
        ready(
            self.networks
                .access(|networks| networks.max_networks())
                .map_err(|err| -> DmError { err.into() }),
        )
    }

    fn connect_max_time_seconds(
        &self,
        _ctx: impl ReadContext,
    ) -> impl Future<Output = Result<u8, DmError>> {
        ready(Ok(self.net_ctl.connect_max_time_seconds()))
    }

    fn scan_max_time_seconds(
        &self,
        _ctx: impl ReadContext,
    ) -> impl Future<Output = Result<u8, DmError>> {
        ready(Ok(self.net_ctl.scan_max_time_seconds()))
    }

    fn supported_wi_fi_bands<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<
            ToTLVArrayBuilder<P, WiFiBandEnum>,
            ToTLVBuilder<P, WiFiBandEnum>,
        >,
    ) -> impl Future<Output = Result<P, DmError>> {
        ready(match builder {
            ArrayAttributeRead::ReadAll(builder) => builder.with(|builder| {
                let mut builder = Some(builder);
                let mut written = Ok(());

                self.net_ctl
                    .supported_wifi_bands(|band| {
                        // Gone once a push failed
                        match builder.take().map(|builder| builder.push(&band)) {
                            Some(Ok(next)) => {
                                builder = Some(next);
                                return ControlFlow::Continue(());
                            }
                            Some(Err(e)) => written = Err(e),
                            None => (),
                        }

                        ControlFlow::Break(())
                    })
                    .map_err(net_ctl_im_failure)?;

                written?;

                Ok(unwrap!(builder.take()).end()?)
            }),
            ArrayAttributeRead::ReadOne(index, builder) => {
                let mut current = 0;
                let mut found = None;

                self.net_ctl
                    .supported_wifi_bands(|band| {
                        if current == index {
                            found = Some(band);
                            ControlFlow::Break(())
                        } else {
                            current += 1;
                            ControlFlow::Continue(())
                        }
                    })
                    .map_err(net_ctl_im_failure)
                    .and_then(|()| match found {
                        Some(band) => Ok(builder.set(&band)?),
                        None => Err(ImStatusErrorCode::ConstraintError.into()),
                    })
            }
            ArrayAttributeRead::ReadNone(builder) => builder.end().map_err(Into::into),
        })
    }

    fn supported_thread_features(
        &self,
        _ctx: impl ReadContext,
    ) -> impl Future<Output = Result<ThreadCapabilitiesBitmap, DmError>> {
        ready(Ok(self.net_ctl.supported_thread_features()))
    }

    fn thread_version(&self, _ctx: impl ReadContext) -> impl Future<Output = Result<u16, DmError>> {
        ready(Ok(self.net_ctl.thread_version()))
    }

    fn networks<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<NetworkInfoStructArrayBuilder<P>, NetworkInfoStructBuilder<P>>,
    ) -> impl Future<Output = Result<P, DmError>> {
        // A network reads as connected when the node has a network up *and* the
        // last network it connected to is this one. The liveness half has to
        // come from the diagnostics hook rather than `LastNetworkingStatus`,
        // which records the last operation and stays `Success` even after the
        // link has since dropped.
        let connected = |network_id: &[u8]| -> Result<bool, DmError> {
            if !self.wireless_diag.connected().map_err(net_ctl_im_failure)? {
                return Ok(false);
            }

            self.net_ctl
                .last_network_id(|last| last == Some(network_id))
                .map_err(net_ctl_im_failure)
        };

        ready(self.networks.access(|networks| match builder {
            ArrayAttributeRead::ReadAll(builder) => builder.with(|builder| {
                let mut builder = Some(builder);

                let mut push = |network_id: &[u8]| -> Result<(), DmError> {
                    builder = Some(network_read_into(
                        network_id,
                        connected(network_id)?,
                        unwrap!(builder.take()).push()?,
                    )?);

                    Ok(())
                };

                let mut result = Ok(());

                networks.networks(&mut |network_id| {
                    result = push(network_id);

                    if result.is_ok() {
                        ControlFlow::Continue(())
                    } else {
                        ControlFlow::Break(())
                    }
                })?;

                result?;

                Ok::<_, DmError>(unwrap!(builder.take()).end()?)
            }),
            ArrayAttributeRead::ReadOne(index, builder) => {
                let mut current = 0;
                let mut builder = Some(builder);
                let mut parent = None;

                let mut read = |network_id: &[u8]| -> Result<(), DmError> {
                    parent = Some(network_read_into(
                        network_id,
                        connected(network_id)?,
                        unwrap!(builder.take()),
                    )?);

                    Ok(())
                };

                let mut result = Ok(());

                networks.networks(&mut |network_id| {
                    if current == index {
                        result = read(network_id);

                        // The network asked for is read
                        return ControlFlow::Break(());
                    }

                    current += 1;

                    ControlFlow::Continue(())
                })?;

                result?;

                if let Some(parent) = parent {
                    Ok(parent)
                } else {
                    Err(ImStatusErrorCode::ConstraintError.into())
                }
            }
            ArrayAttributeRead::ReadNone(builder) => Ok(builder.end()?),
        }))
    }

    fn interface_enabled(
        &self,
        _ctx: impl ReadContext,
    ) -> impl Future<Output = Result<bool, DmError>> {
        ready(
            self.networks
                .access(|networks| networks.enabled())
                .map_err(|err| -> DmError { err.into() }),
        )
    }

    fn last_networking_status(
        &self,
        _ctx: impl ReadContext,
    ) -> impl Future<Output = Result<Nullable<NetworkCommissioningStatusEnum>, DmError>> {
        ready((|| {
            if !self.has_networks()? {
                return Ok(Nullable::none());
            }

            self.net_ctl
                .last_networking_status()
                .map(Nullable::new)
                .map_err(net_ctl_im_failure)
        })())
    }

    fn last_network_id<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: NullableBuilder<P, OctetsBuilder<P>>,
    ) -> impl Future<Output = Result<P, DmError>> {
        ready((|| {
            if !self.has_networks()? {
                return builder.null().map_err(Into::into);
            }

            self.net_ctl
                .last_network_id(|network_id| {
                    if let Some(network_id) = network_id {
                        Ok(builder.non_null()?.set(Octets::new(network_id))?)
                    } else {
                        Ok(builder.null()?)
                    }
                })
                .map_err(net_ctl_im_failure)?
        })())
    }

    fn last_connect_error_value(
        &self,
        _ctx: impl ReadContext,
    ) -> impl Future<Output = Result<Nullable<i32>, DmError>> {
        ready((|| {
            if !self.has_networks()? {
                return Ok(Nullable::none());
            }

            self.net_ctl
                .last_connect_error_value()
                .map(Nullable::new)
                .map_err(net_ctl_im_failure)
        })())
    }

    async fn set_interface_enabled(
        &self,
        ctx: impl WriteContext,
        value: bool,
    ) -> Result<(), DmError> {
        // Refused here if the interface cannot be disabled
        self.net_ctl
            .set_enabled(value)
            .map_err(net_ctl_im_failure)?;

        let mut persist = Persist::new(ctx.kv());

        ctx.transaction_id().with_state(self.matter, |state| {
            let stored = self
                .networks
                .access(|networks| -> Result<(), NetworksError> {
                    networks.set_enabled(value)?;

                    // Under an armed fail-safe the change is staged: `FailSafeCommit`
                    // persists it and `FailSafeExpiry` reverts it, which recovers an
                    // interface disabled by the administrator talking over it
                    if !state.failsafe.is_armed() {
                        persist.store(self.networks_key, |buf| networks.save(buf))?;
                    }

                    Ok(())
                });

            Ok::<_, DmError>(stored?)
        })?;

        Ok(persist.run()?)
    }

    async fn handle_scan_networks<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: ScanNetworksRequest<'_>,
        response: ScanNetworksResponseBuilder<P>,
    ) -> Result<P, DmError> {
        match self.net_ctl.net_type() {
            NetworkType::Thread => {
                let mut builder = Some(response);
                let mut array_builder = None;
                let mut skipped = 0;

                let write = |network: &NetworkScanInfo| {
                    let mut abuilder = if let Some(builder) = builder.take() {
                        builder
                            .networking_status(NetworkCommissioningStatusEnum::Success)?
                            .debug_text(None)?
                            .wi_fi_scan_results()?
                            .none()
                            .thread_scan_results()?
                            .some()?
                    } else {
                        unwrap!(array_builder.take())
                    };

                    // Skip all results after the first one that does not fit,
                    // as they are weaker
                    if skipped > 0
                        || !push_scan_result(&mut abuilder, |parent| {
                            network.thread_read_into(
                                ThreadInterfaceScanResultStructBuilder::new(
                                    parent,
                                    &TLVTag::Anonymous,
                                )?,
                            )?;

                            Ok(())
                        })?
                    {
                        skipped += 1;
                    }

                    array_builder = Some(abuilder);

                    Ok(())
                };

                // The SSID field means nothing on Thread and is ignored
                let status = scan_into(&self.net_ctl, None, write).await?;

                if skipped > 0 {
                    info!("{} scan results did not fit in the response", skipped);
                }

                self.apply_breadcrumb(&ctx, status, request.breadcrumb()?)?;

                // The results list is mandatory on Thread, even when empty
                if let Some(builder) = builder {
                    Ok(builder
                        .networking_status(status)?
                        .debug_text(None)?
                        .wi_fi_scan_results()?
                        .none()
                        .thread_scan_results()?
                        .some()?
                        .end()?
                        .end()?)
                } else {
                    check_scanned(status)?;

                    Ok(unwrap!(array_builder.take()).end()?.end()?)
                }
            }
            NetworkType::Wifi => {
                let mut builder = Some(response);
                let mut array_builder = None;
                let mut skipped = 0;

                let write = |network: &NetworkScanInfo| {
                    let mut abuilder = if let Some(builder) = builder.take() {
                        builder
                            .networking_status(NetworkCommissioningStatusEnum::Success)?
                            .debug_text(None)?
                            .wi_fi_scan_results()?
                            .some()?
                    } else {
                        unwrap!(array_builder.take())
                    };

                    // Skip all results after the first one that does not fit,
                    // as they are weaker
                    if skipped > 0
                        || !push_scan_result(&mut abuilder, |parent| {
                            network.wifi_read_into(WiFiInterfaceScanResultStructBuilder::new(
                                parent,
                                &TLVTag::Anonymous,
                            )?)?;

                            Ok(())
                        })?
                    {
                        skipped += 1;
                    }

                    array_builder = Some(abuilder);

                    Ok(())
                };

                // An empty SSID asks for an undirected scan, like a null one
                let ssid = request
                    .ssid()?
                    .as_ref()
                    .and_then(|ssid| ssid.as_opt_ref())
                    .map(|ssid| ssid.0)
                    .filter(|ssid| !ssid.is_empty());

                let status = scan_into(&self.net_ctl, ssid, write).await?;

                if skipped > 0 {
                    info!("{} scan results did not fit in the response", skipped);
                }

                self.apply_breadcrumb(&ctx, status, request.breadcrumb()?)?;

                // The results list is mandatory on Wi-Fi, even when empty
                if let Some(builder) = builder {
                    Ok(builder
                        .networking_status(status)?
                        .debug_text(None)?
                        .wi_fi_scan_results()?
                        .some()?
                        .end()?
                        .thread_scan_results()?
                        .none()
                        .end()?)
                } else {
                    check_scanned(status)?;

                    Ok(unwrap!(array_builder.take())
                        .end()?
                        .thread_scan_results()?
                        .none()
                        .end()?)
                }
            }
            NetworkType::Ethernet => Err(ImStatusErrorCode::InvalidAction.into()),
        }
    }

    async fn handle_add_or_update_wi_fi_network<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: AddOrUpdateWiFiNetworkRequest<'_>,
        response: NetworkConfigResponseBuilder<P>,
    ) -> Result<P, DmError> {
        let result = GenCommHandler::with_armed_failsafe(self.matter, &ctx, |_, _| {
            let ssid = request.ssid()?.0;
            let pass = request.credentials()?.0;

            check_wifi_creds(ssid, pass)?;

            let creds = WirelessCreds::Wifi { ssid, pass };

            Ok::<_, DmError>(
                self.networks
                    .access(|networks| networks.add_or_update(&creds)),
            )
        })?;

        let (status, _, index) = NetworkCommissioningStatusEnum::map(result)?;

        self.apply_breadcrumb(&ctx, status, request.breadcrumb()?)?;

        // Networks list mutated
        ctx.notify_own_cluster_changed();

        status.read_into(index, response)
    }

    async fn handle_add_or_update_thread_network<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: AddOrUpdateThreadNetworkRequest<'_>,
        response: NetworkConfigResponseBuilder<P>,
    ) -> Result<P, DmError> {
        let result = GenCommHandler::with_armed_failsafe(self.matter, &ctx, |_, _| {
            let dataset_tlv = request.operational_dataset()?.0;

            if dataset_tlv.len() > MAX_DATASET_LEN {
                return Err(ImStatusErrorCode::ConstraintError.into());
            }

            let creds = WirelessCreds::Thread { dataset_tlv };

            Ok::<_, DmError>(
                self.networks
                    .access(|networks| networks.add_or_update(&creds)),
            )
        })?;

        let (status, _, index) = NetworkCommissioningStatusEnum::map(result)?;

        self.apply_breadcrumb(&ctx, status, request.breadcrumb()?)?;

        // Networks list mutated
        ctx.notify_own_cluster_changed();

        status.read_into(index, response)
    }

    async fn handle_remove_network<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: RemoveNetworkRequest<'_>,
        response: NetworkConfigResponseBuilder<P>,
    ) -> Result<P, DmError> {
        let result = GenCommHandler::with_armed_failsafe(self.matter, &ctx, |_, _| {
            let network_id = request.network_id()?.0;

            Ok::<_, DmError>(self.networks.access(|networks| networks.remove(network_id)))
        })?;

        let (status, _, index) = NetworkCommissioningStatusEnum::map(result)?;

        self.apply_breadcrumb(&ctx, status, request.breadcrumb()?)?;

        // Networks list mutated
        ctx.notify_own_cluster_changed();

        status.read_into(index, response)
    }

    async fn handle_connect_network<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: ConnectNetworkRequest<'_>,
        mut response: ConnectNetworkResponseBuilder<P>,
    ) -> Result<P, DmError> {
        if request.network_id()?.0.len() > MAX_WIRELESS_NETWORK_ID_LEN {
            return Err(ImStatusErrorCode::ConstraintError.into());
        }

        // 0 when connecting takes no time (e.g. while commissioning over BLE): no deadline then
        let timeout_ms = match self.net_ctl.connect_max_time_seconds() {
            0 => None,
            secs => Some(u32::from(secs) * 1000),
        };

        let buf = response.writer().available_space();

        let (creds, mut status, mut err_code) = match self.net_ctl.net_type() {
            NetworkType::Thread => {
                let mut dataset_len = 0;

                let result = GenCommHandler::with_armed_failsafe(self.matter, &ctx, |_, _| {
                    let network_id = request.network_id()?.0;

                    self.networks.access(|networks| {
                        let mut copy = |creds: &WirelessCreds| -> Result<(), DmError> {
                            let WirelessCreds::Thread { dataset_tlv } = creds else {
                                error!("Thread creds expected");
                                return Err(ImStatusErrorCode::InvalidAction.into());
                            };

                            if dataset_tlv.len() > buf.len() {
                                error!("Dataset too large");
                                return Err(ImStatusErrorCode::ConstraintError.into());
                            }

                            buf[..dataset_tlv.len()].copy_from_slice(dataset_tlv);
                            dataset_len = dataset_tlv.len();

                            Ok(())
                        };

                        let mut copied = Ok(());

                        let found = networks.creds(network_id, &mut |creds| copied = copy(creds));

                        copied?;

                        // The result of the networks is returned inside the
                        // `Ok`, for `NetworkCommissioningStatusEnum::map`.
                        Ok::<_, DmError>(found.and_then(|index| {
                            // `ConnectNetwork` is a staged, fail-safe-gated
                            // change like the list mutations: flip the store
                            // to unmanaged so the `WirelessMgr` stands down
                            // for the rest of the window instead of racing
                            // the connect we are about to perform.
                            networks.set_managed(false)?;

                            // Connecting re-enables a disabled interface
                            networks.set_enabled(true)?;

                            Ok(index)
                        }))
                    })
                })?;

                let (status, err_code, _) = NetworkCommissioningStatusEnum::map(result)?;

                let creds = WirelessCreds::Thread {
                    dataset_tlv: &buf[..dataset_len],
                };

                (creds, status, err_code)
            }
            NetworkType::Wifi => {
                let (ssid_buf, pass_buf) = buf.split_at_mut(buf.len() / 2);
                let mut ssid_len = 0;
                let mut pass_len = 0;

                let result = GenCommHandler::with_armed_failsafe(self.matter, &ctx, |_, _| {
                    let network_id = request.network_id()?.0;

                    self.networks.access(|networks| {
                        let mut copy = |creds: &WirelessCreds| -> Result<(), DmError> {
                            let WirelessCreds::Wifi { ssid, pass } = creds else {
                                error!("Wifi creds expected");
                                return Err(ImStatusErrorCode::InvalidAction.into());
                            };

                            if ssid.len() > ssid_buf.len() {
                                error!("SSID too large");
                                return Err(ImStatusErrorCode::ConstraintError.into());
                            }

                            if pass.len() > pass_buf.len() {
                                error!("Password too large");
                                return Err(ImStatusErrorCode::ConstraintError.into());
                            }

                            ssid_buf[..ssid.len()].copy_from_slice(ssid);
                            ssid_len = ssid.len();
                            pass_buf[..pass.len()].copy_from_slice(pass);
                            pass_len = pass.len();

                            Ok(())
                        };

                        let mut copied = Ok(());

                        let found = networks.creds(network_id, &mut |creds| copied = copy(creds));

                        copied?;

                        // The result of the networks is returned inside the
                        // `Ok`, for `NetworkCommissioningStatusEnum::map`.
                        Ok::<_, DmError>(found.and_then(|index| {
                            // As for the Thread branch: `ConnectNetwork` is a
                            // staged, fail-safe-gated change.
                            networks.set_managed(false)?;
                            networks.set_enabled(true)?;

                            Ok(index)
                        }))
                    })
                })?;

                let (status, err_code, _) = NetworkCommissioningStatusEnum::map(result)?;

                let creds = WirelessCreds::Wifi {
                    ssid: &ssid_buf[..ssid_len],
                    pass: &pass_buf[..pass_len],
                };

                (creds, status, err_code)
            }
            NetworkType::Ethernet => {
                return Err(ImStatusErrorCode::InvalidAction.into());
            }
        };

        if matches!(status, NetworkCommissioningStatusEnum::Success) {
            self.apply_enabled()?;

            (status, err_code, _) = NetworkCommissioningStatusEnum::map_ctl(
                connect_with_retries(&self.net_ctl, &creds, CONNECT_NETWORK_DELAYS_MS, timeout_ms)
                    .await,
            )?;
        }

        self.apply_breadcrumb(&ctx, status, request.breadcrumb()?)?;

        // LastNetworkingStatus / LastNetworkID / LastConnectErrorValue mutated
        ctx.notify_own_cluster_changed();

        Ok(response
            .networking_status(status)?
            .debug_text(None)?
            .error_value(Nullable::new(err_code))?
            .end()?)
    }

    async fn handle_reorder_network<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: ReorderNetworkRequest<'_>,
        response: NetworkConfigResponseBuilder<P>,
    ) -> Result<P, DmError> {
        let result = GenCommHandler::with_armed_failsafe(self.matter, &ctx, |_, _| {
            let index = request.network_index()? as _;
            let network_id = request.network_id()?.0;

            Ok::<_, DmError>(
                self.networks
                    .access(|networks| networks.reorder(index, network_id)),
            )
        })?;

        let (status, _, index) = NetworkCommissioningStatusEnum::map(result)?;

        self.apply_breadcrumb(&ctx, status, request.breadcrumb()?)?;

        // Networks order mutated
        ctx.notify_own_cluster_changed();

        status.read_into(index, response)
    }

    // Part of the Wi-Fi per-device-credentials feature, which is not supported
    fn handle_query_identity<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _request: QueryIdentityRequest<'_>,
        _response: QueryIdentityResponseBuilder<P>,
    ) -> impl Future<Output = Result<P, DmError>> {
        ready(Err(ImStatusErrorCode::UnsupportedCommand.into()))
    }
}

impl<N, T> Debug for NetCommHandler<'_, N, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetCommHandler")
            .field("dataver", &self.dataver.get())
            .field("endpoint_id", &self.endpoint_id)
            .field("networks_key", &self.networks_key)
            .finish()
    }
}

#[cfg(feature = "defmt")]
impl<N, T> defmt::Format for NetCommHandler<'_, N, T> {
    fn format(&self, f: defmt::Formatter) {
        defmt::write!(
            f,
            "NetCommHandler {{ dataver: {}, endpoint_id: {}, networks_key: {} }}",
            self.dataver.get(),
            self.endpoint_id,
            self.networks_key
        );
    }
}

/// Scan for networks, and write each one found with `write`.
///
/// Returns the networking status of the scan. Fails if `write` does, which also
/// ends the scan, or if the outcome of the scan is not a networking status.
async fn scan_into<T, F>(
    net_ctl: &T,
    network: Option<&[u8]>,
    mut write: F,
) -> Result<NetworkCommissioningStatusEnum, DmError>
where
    T: NetCtl,
    F: FnMut(&NetworkScanInfo) -> Result<(), DmError> + MaybeSend,
{
    let mut written = Ok(());

    let result = net_ctl
        .scan(network, |network| {
            // `write` must not run again after it failed
            if written.is_ok() {
                written = write(network);
            }

            if written.is_ok() {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })
        .await;

    written?;

    let (status, _, _) = NetworkCommissioningStatusEnum::map_ctl(result)?;

    Ok(status)
}

/// Fail if the scan failed after the first networks were already reported: the
/// response up to them says `Success`, so only the status of the command is left to
/// tell the failure with.
fn check_scanned(status: NetworkCommissioningStatusEnum) -> Result<(), DmError> {
    if matches!(status, NetworkCommissioningStatusEnum::Success) {
        Ok(())
    } else {
        Err(ImStatusErrorCode::Failure.into())
    }
}

/// Write one scan result into the array of a `ScanNetworksResponse` with `f`.
///
/// If the result does not fit, remove what `f` wrote and return `false`.
fn push_scan_result<P, F>(parent: &mut P, f: F) -> Result<bool, DmError>
where
    P: TLVBuilderParent,
    F: FnOnce(&mut P) -> Result<(), DmError>,
{
    let pos = parent.writer().get_tail();

    match f(parent) {
        Ok(()) if parent.writer().available_space().len() >= SCAN_RESPONSE_TLV_RESERVE_SIZE => {
            Ok(true)
        }
        Err(e) if e.code() != DmErrorCode::TlvNoSpace => Err(e),
        _ => {
            parent.writer().rewind_to(pos);
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::tlv::{TLVElement, TLVWriteParent};
    use crate::utils::futures::block_on;
    use crate::utils::storage::WriteBuf;

    use super::*;

    const SSIDS: [&[u8]; 5] = [b"ssid0", b"ssid1", b"ssid2", b"ssid3", b"ssid4"];

    /// Write the `SSIDS` networks as scan results into a buffer of `len` bytes,
    /// check that the ones written are the first ones and return their number
    /// and the length of the written array.
    fn scan_results(len: usize) -> (usize, usize) {
        let mut buf = [0; 256];
        let mut wb = WriteBuf::new(&mut buf[..len]);

        let mut abuilder = unwrap!(WiFiInterfaceScanResultStructArrayBuilder::new(
            TLVWriteParent::new((), &mut wb),
            &TLVTag::Anonymous,
        ));

        let mut count = 0;

        for ssid in SSIDS {
            let network = NetworkScanInfo::Wifi {
                security: WiFiSecurityBitmap::WPA_2_PERSONAL,
                ssid,
                bssid: &[1, 2, 3, 4, 5, 6],
                channel: 6,
                band: WiFiBandEnum::V2G4,
                rssi: -50,
            };

            let pushed = unwrap!(push_scan_result(&mut abuilder, |parent| {
                network.wifi_read_into(WiFiInterfaceScanResultStructBuilder::new(
                    parent,
                    &TLVTag::Anonymous,
                )?)?;

                Ok(())
            }));

            if !pushed {
                break;
            }

            count += 1;
        }

        unwrap!(abuilder.end());

        let array = unwrap!(TLVElement::new(wb.as_slice()).array());

        let mut decoded = 0;
        for (element, ssid) in array.iter().zip(SSIDS) {
            let element = unwrap!(element);
            assert_eq!(
                unwrap!(unwrap!(unwrap!(element.r#struct()).ctx(1)).str()),
                ssid
            );
            decoded += 1;
        }

        assert_eq!(decoded, count);

        (count, wb.as_slice().len())
    }

    #[test]
    fn scan_results_that_do_not_fit_are_skipped() {
        let (count, all_len) = scan_results(256);
        assert_eq!(count, SSIDS.len());

        // The array start and end take one byte each
        let entry_len = (all_len - 2) / SSIDS.len();
        assert!(entry_len > SCAN_RESPONSE_TLV_RESERVE_SIZE);

        let fits = |n: usize| 1 + n * entry_len + SCAN_RESPONSE_TLV_RESERVE_SIZE;

        // The fourth result does not fit at all
        assert_eq!(scan_results(fits(3)).0, 3);
        // The fourth result fits, but takes some of the reserved space
        assert_eq!(scan_results(fits(4) - 1).0, 3);
        // The third result takes some of the reserved space
        assert_eq!(scan_results(fits(3) - 1).0, 2);
    }

    /// Reports the `SSIDS` networks, and then ends with `result`.
    struct ScanningNetCtl {
        /// Report the other networks too, after the callback has ended the scan
        ignores_break: bool,
        result: Result<(), NetCtlErrorCode>,
    }

    impl NetCtl for ScanningNetCtl {
        fn net_type(&self) -> NetworkType {
            NetworkType::Wifi
        }

        async fn scan<F>(&self, _network: Option<&[u8]>, mut f: F) -> Result<(), NetCtlError>
        where
            F: FnMut(&NetworkScanInfo) -> ControlFlow<()> + MaybeSend,
        {
            for ssid in SSIDS {
                let end = f(&NetworkScanInfo::Wifi {
                    security: WiFiSecurityBitmap::WPA_2_PERSONAL,
                    ssid,
                    bssid: &[1, 2, 3, 4, 5, 6],
                    channel: 6,
                    band: WiFiBandEnum::V2G4,
                    rssi: -50,
                });

                if end.is_break() && !self.ignores_break {
                    return Ok(());
                }
            }

            Ok(self.result?)
        }

        async fn connect(&self, _creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
            Ok(())
        }
    }

    /// Scan with a controller that ends with `result`, and with a `write` that fails
    /// at the network number `fails_at`. Also returns how many networks were written.
    fn scan(
        result: Result<(), NetCtlErrorCode>,
        ignores_break: bool,
        fails_at: usize,
    ) -> (Result<NetworkCommissioningStatusEnum, DmErrorCode>, usize) {
        let net_ctl = ScanningNetCtl {
            ignores_break,
            result,
        };

        let mut count = 0;

        let result = block_on(scan_into(&net_ctl, None, |_| {
            count += 1;

            if count == fails_at {
                Err(DmErrorCode::TlvNoSpace.into())
            } else {
                Ok(())
            }
        }));

        (result.map_err(|e| e.code()), count)
    }

    #[test]
    fn a_failed_write_ends_the_scan() {
        let failed = Err(DmErrorCode::TlvNoSpace);

        assert_eq!(scan(Ok(()), false, 2), (failed, 2));
        // Also with a controller that goes on regardless, or fails later
        assert_eq!(scan(Ok(()), true, 2), (failed, 2));
        assert_eq!(scan(Err(NetCtlErrorCode::Busy), true, 2), (failed, 2));
    }

    #[test]
    fn a_scan_ends_with_a_networking_status_if_there_is_one() {
        for (code, status) in [
            (
                NetCtlErrorCode::NetworkNotFound,
                NetworkCommissioningStatusEnum::NetworkNotFound,
            ),
            (
                NetCtlErrorCode::Other,
                NetworkCommissioningStatusEnum::UnknownError,
            ),
        ] {
            assert_eq!(scan(Err(code), false, 0), (Ok(status), SSIDS.len()));
            assert!(check_scanned(status).is_err());
        }

        for (code, status) in [
            (NetCtlErrorCode::Busy, ImStatusErrorCode::Busy),
            (
                NetCtlErrorCode::Unsupported,
                ImStatusErrorCode::InvalidAction,
            ),
        ] {
            assert_eq!(
                scan(Err(code), false, 0),
                (Err(DmErrorCode::Status(status)), SSIDS.len())
            );
        }

        let success = NetworkCommissioningStatusEnum::Success;
        assert_eq!(scan(Ok(()), false, 0), (Ok(success), SSIDS.len()));
        assert!(check_scanned(success).is_ok());
    }

    #[test]
    fn wifi_creds_of_valid_lengths_are_taken() {
        let hex_key = [b'a'; 64];

        for pass in [&b""[..], b"12345", b"12345678", &[b'p'; 63], &hex_key] {
            assert!(check_wifi_creds(b"S", pass).is_ok());
        }

        assert!(check_wifi_creds(&[b's'; 32], b"").is_ok());
    }

    #[test]
    fn wifi_creds_of_invalid_lengths_are_constraint_errors() {
        let key = [b'g'; 64];

        for (ssid, pass) in [
            (&b""[..], &b"12345678"[..]),
            (&[b's'; 33], b"12345678"),
            (b"S", b"1"),
            (b"S", b"1234"),
            (b"S", b"123456"),
            (b"S", b"1234567"),
            (b"S", &key),
            (b"S", &[b'a'; 65]),
        ] {
            assert_eq!(
                check_wifi_creds(ssid, pass).unwrap_err().code(),
                ImStatusErrorCode::ConstraintError.into()
            );
        }
    }

    #[test]
    fn invalid_credentials_are_out_of_range() {
        assert_eq!(
            networks_status(NetworksErrorCode::InvalidValue),
            Some(NetworkCommissioningStatusEnum::OutOfRange)
        );
    }
}
