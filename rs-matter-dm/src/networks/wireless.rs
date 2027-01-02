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

//! A module containing various types for managing Thread and Wifi networks.

use core::fmt::{Debug, Display};
use core::ops::ControlFlow;

use crate::dm::clusters::net_comm::{
    self, NetCtlError, NetCtlErrorCode, NetworkCommissioningStatusEnum,
    NetworkCommissioningStatusMap as _, NetworkType, Networks, NetworksError, NetworksErrorCode,
    ThreadCapabilitiesBitmap, WirelessCreds,
};
use crate::dm::clusters::{thread_diag, wifi_diag};
use crate::dm::DmError;
use crate::fmt::Bytes;
use crate::persist::{load_logged, KvBlobStore, PersistError};
use crate::tlv::{FromTLV, TLVElement, TLVTag, TLVWrite, TlvError, TlvErrorCode, ToTLV};
use crate::transport::network::btp::Btp;
use crate::utils::init::{init, Init};
use crate::utils::storage::{Vec, WriteBuf};
use crate::utils::sync::{blocking, MaybeSend, MaybeSendSync};
use crate::utils::timers::Timer;

use super::NetChangeNotif;

pub use mgr::*;
pub use thread::*;
pub use wifi::*;

mod mgr;
mod thread;
mod wifi;

/// The maximum length of a wireless network ID.
/// Coincides with the SSID maximum length because
pub const MAX_WIRELESS_NETWORK_ID_LEN: usize = 32;

/// The number of networks `WifiNetworks`, `ThreadNetworks` and `AnyNetworks` keep, unless
/// told otherwise.
pub const DEFAULT_MAX_NETWORKS: usize = 2;

/// A type alias for representing an owned ID of a wireless (Thread or Wifi) network.
/// Both Thread and Wifi networks use the same ID type which is just an octet string.
///
/// For Thread networks, this is the Extended PAN ID (`u64` as 8 bytes, network order).
/// For Wifi networks, this is the SSID (`u8` array of max length 32 bytes).
pub type OwnedWirelessNetworkId = Vec<u8, MAX_WIRELESS_NETWORK_ID_LEN>;

/// A trait representing the credentials of a wireless network (Wifi or Thread).
///
/// The trait has only two implementations: `Wifi` and `Thread`.
pub trait WirelessNetwork: Send + for<'a> FromTLV<'a> + ToTLV {
    /// The network type (Wifi or Thread)
    const NET_TYPE: NetworkType;

    /// Return the network ID
    ///
    /// For Wifi networks, this is the SSID
    /// For Thread networks, this is the Extended PAN ID (`u64` as 8 bytes, network order)
    fn id(&self) -> &[u8];

    /// Return an in-place initializer for the type
    ///
    /// # Arguments
    /// - `creds`: The credentials of the network with which to initialize the type
    fn init_from<'a>(creds: &'a WirelessCreds<'a>) -> impl Init<Self, NetworksError> + 'a;

    /// Update the credentials of the network
    ///
    /// # Arguments
    /// - `creds`: The new credentials to set
    fn update(&mut self, creds: &WirelessCreds<'_>) -> Result<(), NetworksError>;

    /// Return the credentials of the network
    fn creds(&self) -> WirelessCreds<'_>;

    /// Return a displayable representation of the network
    #[cfg(not(feature = "defmt"))]
    fn display(&self) -> impl Display {
        Self::display_id(self.id())
    }

    /// Return a displayable representation of the network
    #[cfg(feature = "defmt")]
    fn display(&self) -> impl Display + defmt::Format {
        Self::display_id(self.id())
    }

    /// Return a displayable representation of the provided network ID
    #[cfg(not(feature = "defmt"))]
    fn display_id(id: &[u8]) -> impl Display;

    /// Return a displayable representation of the provided network ID
    #[cfg(feature = "defmt")]
    fn display_id(id: &[u8]) -> impl Display + defmt::Format;
}

/// A fixed-size storage for wireless networks credentials.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct WirelessNetworks<const N: usize, T> {
    networks: crate::utils::storage::Vec<T, N>,
    managed: bool,
    enabled: bool,
}

impl<const N: usize, T> Default for WirelessNetworks<N, T>
where
    T: WirelessNetwork,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, T> WirelessNetworks<N, T>
where
    T: WirelessNetwork,
{
    pub const fn new() -> Self {
        Self {
            networks: crate::utils::storage::Vec::new(),
            managed: false,
            enabled: true,
        }
    }

    pub fn init() -> impl Init<Self> {
        init!(Self {
            networks <- crate::utils::storage::Vec::init(),
            managed: false,
            enabled: true,
        })
    }

    /// Reset the state
    pub fn reset(&mut self) {
        self.networks.clear();
        self.managed = false;
        self.enabled = true;
    }

    /// Remove all networks from the provided BLOB store and from memory
    ///
    /// # Arguments
    /// - `store`: the BLOB store to remove the networks from
    /// - `key`: the key the networks are persisted under
    /// - `buf`: a temporary buffer to use for removing the networks
    pub async fn reset_persist<S: KvBlobStore>(
        &mut self,
        mut kv: S,
        key: u16,
        buf: &mut [u8],
    ) -> Result<(), PersistError> {
        self.reset();

        kv.remove(key, buf)?;

        info!("Removed all wireless networks from storage");

        Ok(())
    }

    /// Load all networks from the provided BLOB store
    ///
    /// Networks that cannot be loaded are logged, and leave the store empty.
    ///
    /// # Arguments
    /// - `store`: the BLOB store to load the networks from
    /// - `key`: the key the networks are persisted under
    /// - `buf`: a temporary buffer to use for loading the networks
    pub async fn load_persist<S: KvBlobStore>(
        &mut self,
        mut kv: S,
        key: u16,
        buf: &mut [u8],
    ) -> Result<(), PersistError> {
        self.reset();

        match load_logged(&mut kv, key, buf, |data| -> Result<(), NetworksError> {
            Ok(self.load(data)?)
        }) {
            Ok(Some(())) => info!(
                "Loaded {} wireless networks from storage",
                self.networks.len()
            ),
            Ok(None) => (),
            // `load` may have stopped half-way
            Err(_) => self.reset(),
        }

        Ok(())
    }

    /// Return the network type of the networks persisted in the provided BLOB store
    ///
    /// Does not depend on `T`, so it tells whether the persisted networks are of another
    /// network type than the one about to be run (see `stored_net_type`). `load` ignores
    /// such networks only if they record their type, so check with this one before
    /// running a different network type.
    ///
    /// # Arguments
    /// - `kv`: the BLOB store the networks are persisted in
    /// - `key`: the key the networks are persisted under
    /// - `buf`: a temporary buffer to use for loading the networks
    ///
    /// Returns `None` if nothing is persisted.
    pub async fn persisted_net_type<S: KvBlobStore>(
        mut kv: S,
        key: u16,
        buf: &mut [u8],
    ) -> Result<Option<NetworkType>, NetworksError> {
        match kv.load(key, buf)? {
            Some(data) => Ok(Self::stored_net_type(data)?),
            None => Ok(None),
        }
    }

    /// Return the network type of the state stored in a byte slice (see `store`).
    ///
    /// Does not depend on `T`. A state stored before the network type was recorded
    /// tells it by its first network: a Wifi one has a password.
    ///
    /// # Arguments
    /// - `data`: The byte slice the state is stored in
    ///
    /// Returns `None` for such an older state without networks.
    pub fn stored_net_type(data: &[u8]) -> Result<Option<NetworkType>, TlvError> {
        let root = TLVElement::new(data);

        let networks = if let Ok(structure) = root.structure() {
            if let Some(tag) = structure.find_ctx(3)?.non_empty() {
                return Self::net_type_of(tag.u32()?).map(Some);
            }

            structure.ctx(0)?.array()?
        } else {
            root.array()?
        };

        let Some(network) = networks.iter().next() else {
            return Ok(None);
        };

        let wifi = network?.structure()?.find_ctx(1)?.non_empty().is_some();

        Ok(Some(if wifi {
            NetworkType::Wifi
        } else {
            NetworkType::Thread
        }))
    }

    /// Load the state from a byte slice.
    ///
    /// # Arguments
    /// - `data`: The byte slice to load the state from
    pub fn load(&mut self, data: &[u8]) -> Result<(), TlvError> {
        let root = TLVElement::new(data);

        self.networks.clear();

        // Try new format: struct { ctx(0): networks array, ctx(1): managed bool, ctx(2): enabled bool,
        // ctx(3): network type } (`enabled` defaulting to true and the network type to `T`'s when absent)
        // Fall back to old format: bare TLV array (with managed defaulting to false)
        if let Ok(structure) = root.structure() {
            if let Some(tag) = structure.find_ctx(3)?.non_empty() {
                if tag.u32()? != Self::net_type_tag(T::NET_TYPE) {
                    // E.g. Thread networks read by a Wifi build: none of them is a network of `T`
                    warn!("Ignoring stored networks of another network type");

                    self.reset();

                    return Ok(());
                }
            }

            for network in structure.ctx(0)?.array()?.iter() {
                let network = network?;

                self.networks.push_init(T::init_from_tlv(network), || {
                    TlvErrorCode::CapacityExceeded.into()
                })?;
            }

            self.managed = structure.ctx(1)?.bool()?;
            self.enabled = structure
                .find_ctx(2)?
                .non_empty()
                .map(|enabled| enabled.bool())
                .transpose()?
                .unwrap_or(true);
        } else {
            for network in root.array()?.iter() {
                let network = network?;

                self.networks.push_init(T::init_from_tlv(network), || {
                    TlvErrorCode::CapacityExceeded.into()
                })?;
            }

            self.managed = false;
            self.enabled = true;
        }

        Ok(())
    }

    /// Store the state into a byte slice.
    ///
    /// # Arguments
    /// - `buf`: The byte slice to store the state into
    ///
    /// Returns the number of bytes written into the buffer.
    pub fn store(&self, buf: &mut [u8]) -> Result<usize, TlvError> {
        let mut wb = WriteBuf::new(buf);

        wb.start_struct(&TLVTag::Anonymous)?;

        self.networks.to_tlv(&TLVTag::Context(0), &mut wb)?;
        self.managed.to_tlv(&TLVTag::Context(1), &mut wb)?;
        self.enabled.to_tlv(&TLVTag::Context(2), &mut wb)?;
        Self::net_type_tag(T::NET_TYPE).to_tlv(&TLVTag::Context(3), &mut wb)?;

        wb.end_container()?;

        let tail = wb.get_tail();

        Ok(tail)
    }

    /// Iterate over the registered network credentials
    ///
    /// # Arguments
    /// - `f`: A closure that will be called for each network registered in the storage, until it
    ///   returns `ControlFlow::Break`
    pub fn networks<F>(&self, mut f: F)
    where
        F: FnMut(&T) -> ControlFlow<()>,
    {
        for network in self.networks.iter() {
            if f(network).is_break() {
                break;
            }
        }
    }

    /// Get the credentials of a network by its ID
    ///
    /// # Arguments
    /// - `network_id`: The ID of the network to get
    /// - `f`: A closure that will be called with the credentials of the network, if the network exists
    ///
    /// Returns the index of the network in the storage if the network exists, `NetworkError::NetworkIdNotFound` otherwise
    pub fn network<F>(&self, network_id: &[u8], f: F) -> Result<u8, NetworksError>
    where
        F: FnOnce(&T),
    {
        let networks = self
            .networks
            .iter()
            .enumerate()
            .find(|(_, network)| network.id() == network_id);

        if let Some((index, network)) = networks {
            f(network);

            Ok(index as _)
        } else {
            Err(NetworksErrorCode::NetworkIdNotFound.into())
        }
    }

    /// Get the next network credentials after the one with the given ID
    ///
    /// # Arguments
    /// - `after_network_id`: The ID of the network to get the next one after.
    ///   If no network with the provided network ID exists, the first network in the storage will be returned.
    pub fn next_network<F>(&self, last_network_id: Option<&[u8]>, f: F) -> bool
    where
        F: FnOnce(&T),
    {
        if let Some(last_network_id) = last_network_id {
            info!(
                "Looking for network after the one with ID: {}",
                T::display_id(last_network_id)
            );

            // Return the network positioned after the last one used

            let mut networks = self.networks.iter();

            for network in &mut networks {
                if network.id() == last_network_id {
                    break;
                }
            }

            let network = networks.next();
            if let Some(network) = network {
                info!("Trying with next network - ID: {}", network.display());

                f(network);
                return true;
            }
        }

        // Wrap over
        info!("Wrapping over");

        if let Some(network) = self.networks.first() {
            info!("Trying with first network - ID: {}", network.display());

            f(network);
            true
        } else {
            info!("No networks available");
            false
        }
    }

    /// Add or update a network in the storage
    ///
    /// # Arguments
    /// - `network_id`: The ID of the network to add or update
    /// - `add`: An in-place initializer for the network to add. The initializer will be used only if a network with the provided
    ///   network ID does not exist in the storage
    /// - `update`: A closure that will be called with the network to update. The closure will be called only if a network with the provided
    ///   network ID exists in the storage
    pub fn add_or_update<A, U>(
        &mut self,
        network_id: &[u8],
        add: A,
        update: U,
    ) -> Result<u8, NetworksError>
    where
        A: Init<T, NetworksError>,
        U: FnOnce(&mut T) -> Result<(), NetworksError>,
    {
        let unetwork = self
            .networks
            .iter_mut()
            .enumerate()
            .find(|(_, unetwork)| unetwork.id() == network_id);

        if let Some((index, unetwork)) = unetwork {
            // Update
            update(unetwork)?;

            // A successful list mutation means network changes are now staged
            // under the (armed) fail-safe: flip to unmanaged so the
            // `WirelessMgr` stands down until the changes are either committed
            // (`CommissioningComplete` -> `set_managed(true)`) or reverted
            // (fail-safe expiry -> `load` of the persisted, committed state).
            self.managed = false;

            info!("Updated network with ID {}", unetwork.display());

            Ok(index as _)
        } else if self.networks.len() >= N {
            warn!(
                "Adding network with ID {} failed: too many",
                T::display_id(network_id)
            );

            Err(NetworksErrorCode::BoundsExceeded.into())
        } else {
            // Add
            self.networks
                .push_init(add, || NetworksErrorCode::BoundsExceeded.into())?;

            // See the update branch above.
            self.managed = false;

            info!("Added network with ID {}", T::display_id(network_id));

            Ok((self.networks.len() - 1) as _)
        }
    }

    /// Reorder a network in the storage
    ///
    /// # Arguments
    /// - `index`: The new index of the network
    /// - `network_id`: The ID of the network to reorder
    ///
    /// Returns the new index of the network in the storage, if a network with the provided ID exists
    /// or `NetworkError::NetworkIdNotFound` otherwise
    pub fn reorder(&mut self, index: u8, network_id: &[u8]) -> Result<u8, NetworksError> {
        let cur_index = self
            .networks
            .iter()
            .position(|conf| conf.id() == network_id);

        if let Some(cur_index) = cur_index {
            // Found

            if index < self.networks.len() as u8 {
                let conf = self.networks.remove(cur_index);
                unwrap!(self.networks.insert(index as usize, conf).map_err(|_| ()));

                // Staged change - see `add_or_update`.
                self.managed = false;

                info!(
                    "Network with ID {} reordered to index {}",
                    T::display_id(network_id),
                    index
                );
            } else {
                warn!(
                    "Reordering network with ID {} to index {} failed: out of range",
                    T::display_id(network_id),
                    index
                );

                Err(NetworksErrorCode::OutOfRange)?;
            }
        } else {
            warn!("Network with ID {} not found", T::display_id(network_id));
            Err(NetworksErrorCode::NetworkIdNotFound)?;
        }

        Ok(index)
    }

    /// Remove a network from the storage
    ///
    /// # Arguments
    /// - `network_id`: The ID of the network to remove
    ///
    /// Returns the index of the network in the storage if the network exists and was removed, `NetworkError::NetworkIdNotFound` otherwise
    pub fn remove(&mut self, network_id: &[u8]) -> Result<u8, NetworksError> {
        let index = self
            .networks
            .iter()
            .position(|conf| conf.id() == network_id);

        if let Some(index) = index {
            // Found
            self.networks.remove(index);

            // Staged change - see `add_or_update`.
            self.managed = false;

            info!("Removed network with ID {}", T::display_id(network_id));

            Ok(index as _)
        } else {
            warn!("Network with ID {} not found", T::display_id(network_id));

            Err(NetworksErrorCode::NetworkIdNotFound.into())
        }
    }

    pub fn managed(&self) -> bool {
        self.managed
    }

    pub fn set_managed(&mut self, managed: bool) {
        self.managed = managed;
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// A network type as stored: its Network Commissioning feature bit
    pub(crate) fn net_type_tag(net_type: NetworkType) -> u32 {
        match net_type {
            NetworkType::Ethernet => net_comm::Feature::ETHERNET_NETWORK_INTERFACE.bits(),
            NetworkType::Wifi => net_comm::Feature::WI_FI_NETWORK_INTERFACE.bits(),
            NetworkType::Thread => net_comm::Feature::THREAD_NETWORK_INTERFACE.bits(),
        }
    }

    /// The network type of a stored network type tag
    fn net_type_of(tag: u32) -> Result<NetworkType, TlvError> {
        [
            NetworkType::Ethernet,
            NetworkType::Wifi,
            NetworkType::Thread,
        ]
        .into_iter()
        .find(|net_type| Self::net_type_tag(*net_type) == tag)
        .ok_or_else(|| TlvError::new(TlvErrorCode::InvalidValue))
    }
}

impl<const N: usize, T> Networks for WirelessNetworks<N, T>
where
    T: WirelessNetwork + MaybeSendSync,
{
    fn max_networks(&self) -> Result<u8, NetworksError> {
        Ok(N as _)
    }

    fn networks(&self, f: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), NetworksError> {
        WirelessNetworks::networks(self, |network| f(network.id()));

        Ok(())
    }

    fn creds(
        &self,
        network_id: &[u8],
        f: &mut dyn FnMut(&net_comm::WirelessCreds),
    ) -> Result<u8, NetworksError> {
        WirelessNetworks::network(self, network_id, |network| f(&network.creds()))
    }

    fn next_creds(
        &self,
        last_network_id: Option<&[u8]>,
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<bool, NetworksError> {
        Ok(WirelessNetworks::next_network(
            self,
            last_network_id,
            |network| f(&network.creds()),
        ))
    }

    fn enabled(&self) -> Result<bool, NetworksError> {
        Ok(WirelessNetworks::enabled(self))
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), NetworksError> {
        WirelessNetworks::set_enabled(self, enabled);

        Ok(())
    }

    fn add_or_update(
        &mut self,
        creds: &net_comm::WirelessCreds<'_>,
    ) -> Result<u8, net_comm::NetworksError> {
        WirelessNetworks::add_or_update(self, creds.id()?, T::init_from(creds), |network| {
            network.update(creds)
        })
    }

    fn reorder(&mut self, index: u8, network_id: &[u8]) -> Result<u8, NetworksError> {
        WirelessNetworks::reorder(self, index, network_id)
    }

    fn remove(&mut self, network_id: &[u8]) -> Result<u8, NetworksError> {
        WirelessNetworks::remove(self, network_id)
    }

    fn managed(&self) -> Result<bool, NetworksError> {
        Ok(self.managed())
    }

    fn set_managed(&mut self, managed: bool) -> Result<(), NetworksError> {
        WirelessNetworks::set_managed(self, managed);

        Ok(())
    }

    fn reset(&mut self) -> Result<(), NetworksError> {
        WirelessNetworks::reset(self);

        Ok(())
    }

    fn load(&mut self, data: &[u8]) -> Result<(), NetworksError> {
        Ok(WirelessNetworks::load(self, data)?)
    }

    fn save(&self, buf: &mut [u8]) -> Result<Option<usize>, NetworksError> {
        Ok(Some(WirelessNetworks::store(self, buf)?))
    }

    fn net_type(&self) -> Option<NetworkType> {
        Some(T::NET_TYPE)
    }
}

/// An enum capable of displaying a network ID in a human-readable format.
#[derive(Debug)]
enum DisplayId<'a> {
    Wifi(&'a [u8]),
    Thread(&'a [u8]),
}

impl Display for DisplayId<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DisplayId::Wifi(id) => {
                if let Ok(str) = core::str::from_utf8(id) {
                    write!(f, "Wifi SSID({})", str)
                } else {
                    write!(f, "Wifi SSID({:?})", Bytes(id))
                }
            }
            DisplayId::Thread(id) => write!(f, "Thread ExtPanID({:?})", Bytes(id)),
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for DisplayId<'_> {
    fn format(&self, fmt: defmt::Formatter) {
        match self {
            DisplayId::Wifi(id) => {
                if let Ok(str) = core::str::from_utf8(id) {
                    defmt::write!(fmt, "Wifi SSID({})", str)
                } else {
                    defmt::write!(fmt, "Wifi SSID({:?})", Bytes(id))
                }
            }
            DisplayId::Thread(id) => defmt::write!(fmt, "Thread ExtPanID({:?})", Bytes(id)),
        }
    }
}

/// A no-op implementation of the `net_comm::NetCtl` trait suitable when non-concurrent provisioning over BTP is used.
///
/// This implementation will fail with `NetCtlErrorCode::Busy` for the `scan` method, as the node cannot scan meanwhile,
/// and will silently return `Ok(())` for the `connect` method, which is meeting the non-concurrent provisioning expectations.
pub struct NoopWirelessNetCtl(NetworkType);

impl NoopWirelessNetCtl {
    /// Create a new instance of `NoopWirelessNetCtl` for the provided network type.
    ///
    /// Note that it does not make any sense to use `NetworkType::Ethernet` here, as the Ethernet
    /// network controller should return errors for both `scan` and `connect` methods.
    ///
    /// For Ethernet networks, use `EthNetctl` instead.
    pub const fn new(net_type: NetworkType) -> Self {
        Self(net_type)
    }
}

impl net_comm::NetCtl for NoopWirelessNetCtl {
    fn net_type(&self) -> NetworkType {
        self.0
    }

    fn supports_background_connect(&self) -> bool {
        false
    }

    fn set_enabled(&self, _enabled: bool) -> Result<(), NetCtlError> {
        Ok(())
    }

    async fn scan<F>(&self, _network: Option<&[u8]>, _f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(&net_comm::NetworkScanInfo) -> ControlFlow<()>,
    {
        Err(NetCtlErrorCode::Busy.into())
    }

    async fn connect(&self, creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
        Ok(self.0.check_creds(creds)?)
    }
}

impl NetChangeNotif for NoopWirelessNetCtl {
    async fn wait_changed(&self) {
        core::future::pending().await
    }
}

impl net_comm::NetCtlStatus for NoopWirelessNetCtl {
    fn last_networking_status(
        &self,
    ) -> Result<Option<net_comm::NetworkCommissioningStatusEnum>, NetCtlError> {
        Ok(None)
    }

    fn last_network_id<F, R>(&self, f: F) -> Result<R, NetCtlError>
    where
        F: FnOnce(Option<&[u8]>) -> R,
    {
        Ok(f(None))
    }

    fn last_connect_error_value(&self) -> Result<Option<i32>, NetCtlError> {
        Ok(None)
    }
}

impl wifi_diag::WirelessDiag for NoopWirelessNetCtl {}

impl wifi_diag::WifiDiag for NoopWirelessNetCtl {}

impl thread_diag::ThreadDiag for NoopWirelessNetCtl {}

/// A type holding the status of the last `connect` or `scan` operation for the `NetCtlWithStatus` `NetCtl` + `NetCtlStatus` implementation.
pub struct NetCtlState {
    /// The network ID used in the last scan or connect operation
    pub network_id: OwnedWirelessNetworkId,
    /// The status of the last scan or connect operation
    pub networking_status: Option<NetworkCommissioningStatusEnum>,
    /// The error code of the last scan or connect operation.
    /// If the last operation was scan, this value is `None`.
    pub connect_error_value: Option<i32>,
}

impl NetCtlState {
    /// Create a new, empty instance of `NetCtlState`.
    pub const fn new() -> Self {
        Self {
            network_id: OwnedWirelessNetworkId::new(),
            networking_status: None,
            connect_error_value: None,
        }
    }

    /// Return an in-place initializer for a new, empty `NetCtlState`.
    pub fn init() -> impl Init<Self> {
        init!(Self {
            network_id <- OwnedWirelessNetworkId::init(),
            networking_status: None,
            connect_error_value: None,
        })
    }

    /// Create a new, empty instance of `NetCtlState` wrapped in a mutex.
    pub const fn new_with_mutex() -> NetCtlStateMutex {
        blocking::Mutex::new(Self::new())
    }

    /// Return an in-place initializer for a new, empty `NetCtlState` wrapped in a mutex.
    pub fn init_with_mutex() -> impl Init<NetCtlStateMutex> {
        blocking::Mutex::init(init!(Self {
            network_id <- OwnedWirelessNetworkId::init(),
            networking_status: None,
            connect_error_value: None,
        }))
    }

    /// Return `true` if the network ID is set and the last operation was successful.
    pub fn is_prov_ready(&self) -> bool {
        !self.network_id.is_empty()
            && matches!(
                self.networking_status,
                Some(NetworkCommissioningStatusEnum::Success)
            )
            && self.connect_error_value.is_none()
    }

    /// Update the state with the provided network ID and result of the last operation.
    ///
    /// Return the result of the last operation.
    pub fn update<R>(
        &mut self,
        network_id: Option<&[u8]>,
        result: Result<R, NetCtlError>,
    ) -> Result<R, NetCtlError> {
        self.network_id.clear();

        if let Some(network_id) = network_id {
            unwrap!(self.network_id.extend_from_slice(network_id));
        }

        if let Some((status, err_code)) = NetworkCommissioningStatusEnum::map_ctl_status(&result) {
            self.networking_status = Some(status);
            self.connect_error_value = err_code;
        } else {
            self.networking_status = None;
            self.connect_error_value = None;
        }

        result
    }

    /// Update the state with the provided network ID and result of the last operation.
    ///
    /// Return the result of the last operation.
    pub fn update_with_mutex<R>(
        state: &NetCtlStateMutex,
        network_id: Option<&[u8]>,
        result: Result<R, NetCtlError>,
    ) -> Result<R, NetCtlError> {
        state.lock(|state| state.update(network_id, result))
    }

    /// A utility to wait for provisioning over BTP to be ready.
    /// Provisioning over BTP is considered complete when there is no longer an active connection
    /// and the network ID is set (i.e. method `NetCtl::connect` was called successfully).
    ///
    /// This method is only useful for non-concurrent commisioning using wireless networks and BLE,
    /// and is likely to be used together with `NoopWirelessNetCtl`.
    pub async fn wait_prov_ready(state: &NetCtlStateMutex, _btp: &Btp) {
        while !state.lock(|state| state.is_prov_ready()) {
            // Provisioning over BTP is considered complete when there is no longer an active connection
            // and the network ID is set (i.e. method `NetCtl::connect` was called successfully)

            Timer::after_secs(1).await;
        }
    }
}

impl Default for NetCtlState {
    fn default() -> Self {
        Self::new()
    }
}

/// A type alias for a `NetCtlState` instance wrapped in a mutex.
pub type NetCtlStateMutex = blocking::Mutex<NetCtlState>;

/// A wrapper around a `NetCtl` network controller that additionally implements the `NetCtlStatus`trait.
pub struct NetCtlWithStatusImpl<'a, T> {
    state: &'a NetCtlStateMutex,
    net_ctl: T,
}

impl<'a, T> NetCtlWithStatusImpl<'a, T> {
    /// Create a new instance of `NetCtlWithStatusImpl`.
    ///
    /// # Arguments
    /// - `state`: A reference to a `NetCtlState` instance wrapped in a mutex
    /// - `net_ctl`: A network controller that implements the `NetCtl` trait
    pub const fn new(state: &'a NetCtlStateMutex, net_ctl: T) -> Self {
        Self { state, net_ctl }
    }
}

impl<T> net_comm::NetCtl for NetCtlWithStatusImpl<'_, T>
where
    T: net_comm::NetCtl,
{
    fn net_type(&self) -> NetworkType {
        self.net_ctl.net_type()
    }

    fn supports_background_connect(&self) -> bool {
        self.net_ctl.supports_background_connect()
    }

    fn connect_max_time_seconds(&self) -> u8 {
        self.net_ctl.connect_max_time_seconds()
    }

    fn scan_max_time_seconds(&self) -> u8 {
        self.net_ctl.scan_max_time_seconds()
    }

    fn supported_wifi_bands<F>(&self, f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(net_comm::WiFiBandEnum) -> ControlFlow<()>,
    {
        self.net_ctl.supported_wifi_bands(f)
    }

    fn supported_thread_features(&self) -> ThreadCapabilitiesBitmap {
        self.net_ctl.supported_thread_features()
    }

    fn thread_version(&self) -> u16 {
        self.net_ctl.thread_version()
    }

    fn set_enabled(&self, enabled: bool) -> Result<(), NetCtlError> {
        self.net_ctl.set_enabled(enabled)
    }

    async fn scan<F>(&self, network: Option<&[u8]>, f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(&net_comm::NetworkScanInfo) -> ControlFlow<()> + MaybeSend,
    {
        self.net_ctl.scan(network, f).await
    }

    async fn connect(&self, creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
        let network_id = creds.id()?;

        // Failed until it ends, so that an attempt cancelled before (e.g. by `ConnectNetwork`,
        // when out of time) stays recorded as failed
        let _ = NetCtlState::update_with_mutex::<()>(
            self.state,
            Some(network_id),
            Err(NetCtlErrorCode::OtherConnectionFailure.into()),
        );

        let result = self.net_ctl.connect(creds).await;

        NetCtlState::update_with_mutex(self.state, Some(network_id), result)
    }
}

impl<T> net_comm::NetCtlStatus for NetCtlWithStatusImpl<'_, T>
where
    T: net_comm::NetCtl,
{
    fn last_networking_status(
        &self,
    ) -> Result<Option<NetworkCommissioningStatusEnum>, NetCtlError> {
        Ok(self.state.lock(|state| state.networking_status))
    }

    fn last_network_id<F, R>(&self, f: F) -> Result<R, NetCtlError>
    where
        F: FnOnce(Option<&[u8]>) -> R,
    {
        Ok(self.state.lock(|state| {
            if state.network_id.is_empty() {
                f(None)
            } else {
                f(Some(&state.network_id))
            }
        }))
    }

    fn last_connect_error_value(&self) -> Result<Option<i32>, NetCtlError> {
        Ok(self.state.lock(|state| state.connect_error_value))
    }
}

impl<T> NetChangeNotif for NetCtlWithStatusImpl<'_, T>
where
    T: NetChangeNotif,
{
    async fn wait_changed(&self) {
        self.net_ctl.wait_changed().await
    }
}

impl<T> wifi_diag::WirelessDiag for NetCtlWithStatusImpl<'_, T>
where
    T: wifi_diag::WirelessDiag,
{
    fn connected(&self) -> Result<bool, NetCtlError> {
        self.net_ctl.connected()
    }
}

impl<T> wifi_diag::WifiDiag for NetCtlWithStatusImpl<'_, T>
where
    T: wifi_diag::WifiDiag,
{
    fn bssid(
        &self,
        f: &mut dyn FnMut(Option<&[u8]>) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.bssid(f)
    }

    fn security_type(&self) -> Result<crate::tlv::Nullable<wifi_diag::SecurityTypeEnum>, DmError> {
        self.net_ctl.security_type()
    }

    fn wi_fi_version(&self) -> Result<crate::tlv::Nullable<wifi_diag::WiFiVersionEnum>, DmError> {
        self.net_ctl.wi_fi_version()
    }

    fn channel_number(&self) -> Result<crate::tlv::Nullable<u16>, DmError> {
        self.net_ctl.channel_number()
    }

    fn rssi(&self) -> Result<crate::tlv::Nullable<i8>, DmError> {
        self.net_ctl.rssi()
    }

    fn beacon_lost_count(&self) -> Result<crate::tlv::Nullable<u32>, DmError> {
        self.net_ctl.beacon_lost_count()
    }

    fn beacon_rx_count(&self) -> Result<crate::tlv::Nullable<u32>, DmError> {
        self.net_ctl.beacon_rx_count()
    }

    fn packet_multicast_rx_count(&self) -> Result<crate::tlv::Nullable<u32>, DmError> {
        self.net_ctl.packet_multicast_rx_count()
    }

    fn packet_multicast_tx_count(&self) -> Result<crate::tlv::Nullable<u32>, DmError> {
        self.net_ctl.packet_multicast_tx_count()
    }

    fn packet_unicast_rx_count(&self) -> Result<crate::tlv::Nullable<u32>, DmError> {
        self.net_ctl.packet_unicast_rx_count()
    }

    fn packet_unicast_tx_count(&self) -> Result<crate::tlv::Nullable<u32>, DmError> {
        self.net_ctl.packet_unicast_tx_count()
    }

    fn current_max_rate(&self) -> Result<crate::tlv::Nullable<u64>, DmError> {
        self.net_ctl.current_max_rate()
    }

    fn overrun_count(&self) -> Result<crate::tlv::Nullable<u64>, DmError> {
        self.net_ctl.overrun_count()
    }

    fn reset_counts(&self) -> Result<(), DmError> {
        self.net_ctl.reset_counts()
    }
}

impl<T> thread_diag::ThreadDiag for NetCtlWithStatusImpl<'_, T>
where
    T: thread_diag::ThreadDiag,
{
    fn channel(&self) -> Result<Option<u16>, DmError> {
        self.net_ctl.channel()
    }

    fn routing_role(&self) -> Result<Option<thread_diag::RoutingRoleEnum>, DmError> {
        self.net_ctl.routing_role()
    }

    fn network_name(
        &self,
        f: &mut dyn FnMut(Option<&str>) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.network_name(f)
    }

    fn pan_id(&self) -> Result<Option<u16>, DmError> {
        self.net_ctl.pan_id()
    }

    fn extended_pan_id(&self) -> Result<Option<u64>, DmError> {
        self.net_ctl.extended_pan_id()
    }

    fn mesh_local_prefix(
        &self,
        f: &mut dyn FnMut(Option<&[u8]>) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.mesh_local_prefix(f)
    }

    fn neighbor_table(
        &self,
        f: &mut dyn FnMut(&thread_diag::NeighborTable) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.neighbor_table(f)
    }

    fn route_table(
        &self,
        f: &mut dyn FnMut(&thread_diag::RouteTable) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.route_table(f)
    }

    fn partition_id(&self) -> Result<Option<u32>, DmError> {
        self.net_ctl.partition_id()
    }

    fn weighting(&self) -> Result<Option<u16>, DmError> {
        self.net_ctl.weighting()
    }

    fn data_version(&self) -> Result<Option<u16>, DmError> {
        self.net_ctl.data_version()
    }

    fn stable_data_version(&self) -> Result<Option<u16>, DmError> {
        self.net_ctl.stable_data_version()
    }

    fn leader_router_id(&self) -> Result<Option<u8>, DmError> {
        self.net_ctl.leader_router_id()
    }

    fn ext_address(&self) -> Result<Option<u64>, DmError> {
        self.net_ctl.ext_address()
    }

    fn rloc_16(&self) -> Result<Option<u16>, DmError> {
        self.net_ctl.rloc_16()
    }

    fn security_policy(&self) -> Result<Option<thread_diag::SecurityPolicy>, DmError> {
        self.net_ctl.security_policy()
    }

    fn channel_page0_mask(
        &self,
        f: &mut dyn FnMut(Option<&[u8]>) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.channel_page0_mask(f)
    }

    fn operational_dataset_components(
        &self,
        f: &mut dyn FnMut(
            Option<&thread_diag::OperationalDatasetComponents>,
        ) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.operational_dataset_components(f)
    }

    fn active_network_faults_list(
        &self,
        f: &mut dyn FnMut(thread_diag::NetworkFaultEnum) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.active_network_faults_list(f)
    }

    fn mac_counters(
        &self,
        f: &mut dyn FnMut(Option<&thread_diag::MacCounters>) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.mac_counters(f)
    }

    fn mle_counters(
        &self,
        f: &mut dyn FnMut(Option<&thread_diag::MleCounters>) -> Result<(), DmError>,
    ) -> Result<(), DmError> {
        self.net_ctl.mle_counters(f)
    }

    fn overrun_count(&self) -> Result<u64, DmError> {
        self.net_ctl.overrun_count()
    }

    fn reset_counts(&self) -> Result<(), DmError> {
        self.net_ctl.reset_counts()
    }

    fn active_timestamp(&self) -> Result<Option<u64>, DmError> {
        self.net_ctl.active_timestamp()
    }

    fn pending_timestamp(&self) -> Result<Option<u64>, DmError> {
        self.net_ctl.pending_timestamp()
    }

    fn delay(&self) -> Result<Option<u32>, DmError> {
        self.net_ctl.delay()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use core::ops::ControlFlow;

    use crate::dm::clusters::net_comm::{NetworksCell, NetworksErrorCode, WirelessCreds};
    use crate::dm::networks::NetChangeNotif;
    use crate::utils::futures::block_on;

    use super::wifi::{Wifi, WifiNetworks};
    use super::WirelessNetwork;

    // ── Helper ──

    fn wifi_creds<'a>(ssid: &'a [u8], pass: &'a [u8]) -> WirelessCreds<'a> {
        WirelessCreds::Wifi { ssid, pass }
    }

    fn collect_ssids(nets: &WifiNetworks<4>) -> Vec<Vec<u8>> {
        let mut ids = Vec::new();
        nets.networks(|n| {
            ids.push(n.id().to_vec());
            ControlFlow::Continue(())
        });
        ids
    }

    // ── WirelessNetworks: add / update / remove ──

    #[test]
    fn add_networks() {
        let mut nets = WifiNetworks::<4>::new();

        let idx = nets
            .add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"PassA")), |_| {
                Ok(())
            })
            .unwrap();
        assert_eq!(idx, 0);

        let idx = nets
            .add_or_update(b"B", Wifi::init_from(&wifi_creds(b"B", b"PassB")), |_| {
                Ok(())
            })
            .unwrap();
        assert_eq!(idx, 1);

        assert_eq!(collect_ssids(&nets), vec![b"A".to_vec(), b"B".to_vec()]);
    }

    #[test]
    fn update_existing_network() {
        let mut nets = WifiNetworks::<4>::new();
        nets.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"Old")), |_| Ok(()))
            .unwrap();

        // Update: same SSID, new password
        nets.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"New")), |wifi| {
            wifi.update(&wifi_creds(b"A", b"New"))
        })
        .unwrap();

        // Still one network
        assert_eq!(collect_ssids(&nets).len(), 1);

        // Verify updated password via creds
        let mut pass = Vec::new();
        nets.network(b"A", |w| {
            if let WirelessCreds::Wifi { pass: p, .. } = w.creds() {
                pass.extend_from_slice(p);
            }
        })
        .unwrap();
        assert_eq!(pass, b"New");
    }

    #[test]
    fn add_exceeds_capacity() {
        let mut nets = WifiNetworks::<2>::new();
        nets.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"p")), |_| Ok(()))
            .unwrap();
        nets.add_or_update(b"B", Wifi::init_from(&wifi_creds(b"B", b"p")), |_| Ok(()))
            .unwrap();

        let err = nets.add_or_update(b"C", Wifi::init_from(&wifi_creds(b"C", b"p")), |_| Ok(()));
        assert_eq!(err.unwrap_err().code(), NetworksErrorCode::BoundsExceeded);
    }

    #[test]
    fn remove_network() {
        let mut nets = WifiNetworks::<4>::new();
        nets.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"p")), |_| Ok(()))
            .unwrap();
        nets.add_or_update(b"B", Wifi::init_from(&wifi_creds(b"B", b"p")), |_| Ok(()))
            .unwrap();

        let idx = nets.remove(b"A").unwrap();
        assert_eq!(idx, 0);
        assert_eq!(collect_ssids(&nets), vec![b"B".to_vec()]);
    }

    #[test]
    fn remove_nonexistent() {
        let mut nets = WifiNetworks::<4>::new();
        assert_eq!(
            nets.remove(b"X").unwrap_err().code(),
            NetworksErrorCode::NetworkIdNotFound
        );
    }

    // ── WirelessNetworks: reorder ──

    #[test]
    fn reorder_moves_to_front() {
        let mut nets = WifiNetworks::<4>::new();
        for id in [b"A", b"B", b"C"] {
            nets.add_or_update(
                id.as_slice(),
                Wifi::init_from(&wifi_creds(id, b"p")),
                |_| Ok(()),
            )
            .unwrap();
        }

        // Move C (index 2) to index 0
        nets.reorder(0, b"C").unwrap();
        assert_eq!(
            collect_ssids(&nets),
            vec![b"C".to_vec(), b"A".to_vec(), b"B".to_vec()]
        );
    }

    #[test]
    fn reorder_out_of_range() {
        let mut nets = WifiNetworks::<4>::new();
        nets.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"p")), |_| Ok(()))
            .unwrap();

        assert_eq!(
            nets.reorder(5, b"A").unwrap_err().code(),
            NetworksErrorCode::OutOfRange
        );
    }

    #[test]
    fn reorder_nonexistent() {
        let mut nets = WifiNetworks::<4>::new();
        assert_eq!(
            nets.reorder(0, b"X").unwrap_err().code(),
            NetworksErrorCode::NetworkIdNotFound
        );
    }

    // ── WirelessNetworks: next_network round-robin ──

    #[test]
    fn next_network_iterates_and_wraps() {
        let mut nets = WifiNetworks::<4>::new();
        for id in [b"A", b"B", b"C"] {
            nets.add_or_update(
                id.as_slice(),
                Wifi::init_from(&wifi_creds(id, b"p")),
                |_| Ok(()),
            )
            .unwrap();
        }

        let get_next = |last: Option<&[u8]>| -> Option<Vec<u8>> {
            let mut result = None;
            let found = nets.next_network(last, |w| {
                result = Some(w.id().to_vec());
            });
            if found {
                result
            } else {
                None
            }
        };

        assert_eq!(get_next(None), Some(b"A".to_vec()));
        assert_eq!(get_next(Some(b"A")), Some(b"B".to_vec()));
        assert_eq!(get_next(Some(b"B")), Some(b"C".to_vec()));
        // After last → wraps to first
        assert_eq!(get_next(Some(b"C")), Some(b"A".to_vec()));
        // Unknown ID → first
        assert_eq!(get_next(Some(b"Z")), Some(b"A".to_vec()));
    }

    #[test]
    fn next_network_empty_returns_false() {
        let nets = WifiNetworks::<4>::new();
        let found = nets.next_network(None, |_| {});
        assert!(!found);
    }

    // ── WirelessNetworks: store / load round-trip ──

    #[test]
    fn store_load_round_trip() {
        let mut nets = WifiNetworks::<4>::new();
        nets.add_or_update(
            b"Net1",
            Wifi::init_from(&wifi_creds(b"Net1", b"P1")),
            |_| Ok(()),
        )
        .unwrap();
        nets.add_or_update(
            b"Net2",
            Wifi::init_from(&wifi_creds(b"Net2", b"P2")),
            |_| Ok(()),
        )
        .unwrap();
        nets.set_managed(true);

        let mut buf = [0u8; 512];
        let len = nets.store(&mut buf).unwrap();

        let mut loaded = WifiNetworks::<4>::new();
        loaded.load(&buf[..len]).unwrap();

        assert_eq!(collect_ssids(&loaded), collect_ssids(&nets));
        assert!(loaded.managed());
    }

    // ── WirelessNetworks: managed state ──

    #[test]
    fn managed_default_false() {
        let nets = WifiNetworks::<4>::new();
        assert!(!nets.managed());
    }

    #[test]
    fn set_managed() {
        let mut nets = WifiNetworks::<4>::new();
        nets.set_managed(true);
        assert!(nets.managed());
        nets.set_managed(false);
        assert!(!nets.managed());
    }

    #[test]
    fn mutations_clear_managed() {
        let mut nets = WifiNetworks::<4>::new();

        // A successful add stages a change
        nets.set_managed(true);
        nets.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"p")), |_| Ok(()))
            .unwrap();
        assert!(!nets.managed());

        // ... as does a successful update ...
        nets.set_managed(true);
        nets.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"q")), |network| {
            network.update(&wifi_creds(b"A", b"q"))
        })
        .unwrap();
        assert!(!nets.managed());

        // ... a successful reorder ...
        nets.add_or_update(b"B", Wifi::init_from(&wifi_creds(b"B", b"p")), |_| Ok(()))
            .unwrap();
        nets.set_managed(true);
        nets.reorder(0, b"B").unwrap();
        assert!(!nets.managed());

        // ... and a successful remove.
        nets.set_managed(true);
        nets.remove(b"B").unwrap();
        assert!(!nets.managed());

        // A FAILED operation stages nothing and leaves the state alone.
        nets.set_managed(true);
        assert!(nets.remove(b"NOSUCH").is_err());
        assert!(nets.reorder(42, b"A").is_err());
        assert!(nets.managed());
    }

    // ── WirelessNetworks: reset ──

    #[test]
    fn reset_clears_all() {
        let mut nets = WifiNetworks::<4>::new();
        nets.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"p")), |_| Ok(()))
            .unwrap();
        nets.set_managed(true);

        nets.reset();
        assert!(collect_ssids(&nets).is_empty());
        assert!(!nets.managed());
    }

    // ── WirelessNetworks: enabled state ──

    #[test]
    fn enabled_default_true() {
        let nets = WifiNetworks::<4>::new();
        assert!(nets.enabled());
    }

    #[test]
    fn enabled_store_load_round_trip() {
        let mut nets = WifiNetworks::<4>::new();
        nets.set_enabled(false);

        let mut buf = [0u8; 512];
        let len = nets.store(&mut buf).unwrap();

        let mut loaded = WifiNetworks::<4>::new();
        loaded.load(&buf[..len]).unwrap();
        assert!(!loaded.enabled());

        loaded.reset();
        assert!(loaded.enabled());
    }

    #[test]
    fn load_format_without_enabled() {
        use crate::tlv::{TLVTag, TLVWrite};
        use crate::utils::storage::WriteBuf;

        // The struct format before the `enabled` field was added
        let mut buf = [0u8; 512];
        let mut wb = WriteBuf::new(&mut buf);

        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.start_array(&TLVTag::Context(0)).unwrap();
        wb.end_container().unwrap();
        wb.bool(&TLVTag::Context(1), true).unwrap();
        wb.end_container().unwrap();
        let len = wb.get_tail();

        let mut nets = WifiNetworks::<4>::new();
        nets.set_enabled(false);
        nets.load(&buf[..len]).unwrap();

        assert!(nets.managed());
        assert!(nets.enabled());
    }

    // ── NetworksCell: delegates to inner WifiNetworks correctly ──

    #[test]
    fn networks_cell_access_add_and_read() {
        let shared = NetworksCell::new(WifiNetworks::<4>::new());

        shared.access(|networks| {
            networks
                .add_or_update(&wifi_creds(b"SSID1", b"pass1"))
                .unwrap();
            networks
                .add_or_update(&wifi_creds(b"SSID2", b"pass2"))
                .unwrap();
        });

        // Read back via Networks trait
        let count = shared.access(|networks| {
            let mut count = 0u8;
            networks
                .networks(&mut |_info| {
                    count += 1;
                    ControlFlow::Continue(())
                })
                .unwrap();
            count
        });

        assert_eq!(count, 2);
    }

    #[test]
    fn networks_cell_commissioned_via_access() {
        let shared = NetworksCell::new(WifiNetworks::<4>::new());

        let managed = shared.access(|networks| networks.managed().unwrap());
        assert!(!managed);

        shared.access(|networks| networks.set_managed(true).unwrap());

        let managed = shared.access(|networks| networks.managed().unwrap());
        assert!(managed);
    }

    #[test]
    fn networks_cell_next_creds_round_robin() {
        let shared = NetworksCell::new(WifiNetworks::<4>::new());

        shared.access(|networks| {
            for (ssid, pass) in [(b"A", b"pA"), (b"B", b"pB"), (b"C", b"pC")] {
                networks
                    .add_or_update(&wifi_creds(ssid.as_slice(), pass.as_slice()))
                    .unwrap();
            }
        });

        let get_next_ssid = |last: Option<&[u8]>| -> Option<Vec<u8>> {
            shared.access(|networks| {
                let mut result = None;
                let found = networks
                    .next_creds(last, &mut |creds| {
                        if let WirelessCreds::Wifi { ssid, .. } = creds {
                            result = Some(ssid.to_vec());
                        }
                    })
                    .unwrap();
                if found {
                    result
                } else {
                    None
                }
            })
        };

        assert_eq!(get_next_ssid(None), Some(b"A".to_vec()));
        assert_eq!(get_next_ssid(Some(b"A")), Some(b"B".to_vec()));
        assert_eq!(get_next_ssid(Some(b"C")), Some(b"A".to_vec()));
    }

    // ── Regression: load old-format (bare TLV array, no commissioned field) ──

    #[test]
    fn load_old_format_bare_array() {
        use crate::tlv::{TLVTag, TLVWrite};
        use crate::utils::storage::WriteBuf;

        // Build old-format TLV data: bare anonymous array of Wifi structs.
        // Before the `commissioned` field was added, `store` just serialized the
        // networks Vec directly (without wrapping in a struct).
        let mut buf = [0u8; 512];
        let mut wb = WriteBuf::new(&mut buf);

        wb.start_array(&TLVTag::Anonymous).unwrap();

        // Wifi entry "A" with password "pA"
        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.str(&TLVTag::Context(0), b"A").unwrap();
        wb.str(&TLVTag::Context(1), b"pA").unwrap();
        wb.end_container().unwrap();

        // Wifi entry "B" with password "pB"
        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.str(&TLVTag::Context(0), b"B").unwrap();
        wb.str(&TLVTag::Context(1), b"pB").unwrap();
        wb.end_container().unwrap();

        wb.end_container().unwrap();
        let len = wb.get_tail();

        // Load using new code (should handle old format gracefully)
        let mut nets = WifiNetworks::<4>::new();
        nets.load(&buf[..len]).unwrap();

        assert_eq!(collect_ssids(&nets), vec![b"A".to_vec(), b"B".to_vec()]);
        assert!(
            !nets.managed(),
            "Old format should default managed to false"
        );
    }

    #[test]
    fn thread_dataset_that_cannot_be_joined_is_refused() {
        use super::thread::{Thread, ThreadNetworks};

        // Just the Extended PAN ID TLV
        const DATASET: &[u8] = &[0x02, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];

        let creds = WirelessCreds::Thread {
            dataset_tlv: DATASET,
        };

        let mut thread = ThreadNetworks::<4>::new();
        let err = thread
            .add_or_update(&DATASET[2..], Thread::init_from(&creds), |_| Ok(()))
            .unwrap_err();

        assert_eq!(err.code(), NetworksErrorCode::InvalidValue);
        assert!(thread.networks.is_empty());
    }

    #[test]
    fn load_ignores_another_network_type() {
        use super::thread::{Thread, ThreadNetworks};

        // A Thread dataset: Extended PAN ID, Channel, PAN ID, Network Key
        const DATASET: &[u8] = &[
            0x02, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, //
            0x00, 0x03, 0x00, 0x00, 0x0f, //
            0x01, 0x02, 0x12, 0x34, //
            0x05, 0x10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        ];

        let mut buf = [0u8; 512];

        let mut thread = ThreadNetworks::<4>::new();
        thread
            .add_or_update(
                &DATASET[2..10],
                Thread::init_from(&WirelessCreds::Thread {
                    dataset_tlv: DATASET,
                }),
                |_| Ok(()),
            )
            .unwrap();
        thread.set_managed(true);
        let len = thread.store(&mut buf).unwrap();

        let mut wifi = WifiNetworks::<4>::new();
        wifi.load(&buf[..len]).unwrap();
        assert!(collect_ssids(&wifi).is_empty());
        assert!(!wifi.managed());

        let mut wifi = WifiNetworks::<4>::new();
        wifi.add_or_update(b"A", Wifi::init_from(&wifi_creds(b"A", b"p")), |_| Ok(()))
            .unwrap();
        wifi.set_managed(true);
        let len = wifi.store(&mut buf).unwrap();

        let mut thread = ThreadNetworks::<4>::new();
        thread.load(&buf[..len]).unwrap();
        let mut count = 0;
        thread.networks(|_| {
            count += 1;
            ControlFlow::Continue(())
        });
        assert_eq!(count, 0);
        assert!(!thread.managed());
    }

    #[test]
    fn stored_net_type_tagged_and_older() {
        use crate::dm::clusters::net_comm::NetworkType;
        use crate::tlv::{TLVTag, TLVWrite};
        use crate::utils::storage::WriteBuf;

        use super::thread::ThreadNetworks;

        // A Thread dataset with just the Extended PAN ID TLV
        const DATASET: &[u8] = &[0x02, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];

        let mut buf = [0u8; 512];

        // Tagged, even without networks
        let len = ThreadNetworks::<4>::new().store(&mut buf).unwrap();
        assert_eq!(
            WifiNetworks::<4>::stored_net_type(&buf[..len]).unwrap(),
            Some(NetworkType::Thread)
        );

        let len = WifiNetworks::<4>::new().store(&mut buf).unwrap();
        assert_eq!(
            WifiNetworks::<4>::stored_net_type(&buf[..len]).unwrap(),
            Some(NetworkType::Wifi)
        );

        // Older struct format: told by the first network
        let mut wb = WriteBuf::new(&mut buf);
        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.start_array(&TLVTag::Context(0)).unwrap();
        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.str(&TLVTag::Context(0), DATASET).unwrap();
        wb.end_container().unwrap();
        wb.end_container().unwrap();
        wb.bool(&TLVTag::Context(1), true).unwrap();
        wb.end_container().unwrap();
        let len = wb.get_tail();

        assert_eq!(
            WifiNetworks::<4>::stored_net_type(&buf[..len]).unwrap(),
            Some(NetworkType::Thread)
        );

        // Older bare array format
        let mut wb = WriteBuf::new(&mut buf);
        wb.start_array(&TLVTag::Anonymous).unwrap();
        wb.start_struct(&TLVTag::Anonymous).unwrap();
        wb.str(&TLVTag::Context(0), b"A").unwrap();
        wb.str(&TLVTag::Context(1), b"pA").unwrap();
        wb.end_container().unwrap();
        wb.end_container().unwrap();
        let len = wb.get_tail();

        assert_eq!(
            WifiNetworks::<4>::stored_net_type(&buf[..len]).unwrap(),
            Some(NetworkType::Wifi)
        );

        // Older format without networks
        let mut wb = WriteBuf::new(&mut buf);
        wb.start_array(&TLVTag::Anonymous).unwrap();
        wb.end_container().unwrap();
        let len = wb.get_tail();

        assert_eq!(
            WifiNetworks::<4>::stored_net_type(&buf[..len]).unwrap(),
            None
        );
    }

    // ── Regression: save() must not trigger a change notification ──

    #[test]
    fn networks_cell_save_does_not_trigger_change() {
        use crate::utils::futures::{select, Either};
        use core::pin::pin;

        let shared = NetworksCell::new(WifiNetworks::<4>::new());

        // Add a network → triggers notification
        shared.access(|n| n.add_or_update(&wifi_creds(b"A", b"p")).unwrap());

        // Consume the notification
        block_on(shared.wait_changed());

        // Save (should NOT trigger notification)
        shared.access(|n| {
            let mut buf = [0u8; 512];
            n.save(&mut buf).unwrap();
        });

        // Check: wait_state_changed should NOT be ready.
        // `select` is biased towards the first future, so if the notification was
        // triggered, it would resolve first. `ready(())` resolves immediately so
        // if the notification was NOT triggered, the second branch wins.
        let notified = block_on(async {
            match select(pin!(shared.wait_changed()), pin!(core::future::ready(()))).await {
                Either::First(_) => true,
                Either::Second(_) => false,
            }
        });

        assert!(!notified, "save() must not trigger change notification");
    }

    // ── NetCtlWithStatusImpl ──

    #[test]
    fn dropped_connect_is_recorded_as_failed() {
        use core::future::Future;
        use core::ops::ControlFlow;
        use core::pin::pin;
        use core::task::{Context, Waker};

        use crate::dm::clusters::net_comm::{
            NetCtl, NetCtlError, NetCtlStatus, NetworkCommissioningStatusEnum, NetworkScanInfo,
            NetworkType,
        };
        use crate::utils::sync::MaybeSend;

        use super::{NetCtlState, NetCtlWithStatusImpl};

        /// A controller whose `connect` never ends
        struct HangingNetCtl;

        impl NetCtl for HangingNetCtl {
            fn net_type(&self) -> NetworkType {
                NetworkType::Wifi
            }

            async fn scan<F>(&self, _network: Option<&[u8]>, _f: F) -> Result<(), NetCtlError>
            where
                F: FnMut(&NetworkScanInfo) -> ControlFlow<()> + MaybeSend,
            {
                Ok(())
            }

            async fn connect(&self, _creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
                core::future::pending().await
            }
        }

        let state = NetCtlState::new_with_mutex();
        let net_ctl = NetCtlWithStatusImpl::new(&state, HangingNetCtl);

        let creds = wifi_creds(b"SSID", b"Pass");

        {
            let mut connect = pin!(net_ctl.connect(&creds));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(connect.as_mut().poll(&mut cx).is_pending());
        }

        assert_eq!(
            net_ctl.last_networking_status().unwrap(),
            Some(NetworkCommissioningStatusEnum::OtherConnectionFailure)
        );
        assert!(net_ctl
            .last_network_id(|id| id == Some(b"SSID".as_slice()))
            .unwrap());
    }
}
