/*
 *
 *    Copyright (c) 2026 Project CHIP Authors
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

//! The networks store of the node: the credentials of the wireless networks
//! it may connect to, and their persistence.

use core::fmt;
use core::ops::ControlFlow;

use rs_matter_tlv::{TlvError, TlvErrorCode};

use crate::dm::{DmError, DmErrorCode};
use crate::error::ErrorCode;
use crate::im::ImStatusErrorCode;
use crate::persist::{KvBlobStoreAccess, Persist, PersistError, PersistErrorCode};
use crate::utils::sync::MaybeSendSync;

/// Network type supported by the `NetCtl` implementations
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NetworkType {
    Ethernet,
    Wifi,
    Thread,
}

impl NetworkType {
    /// Check if the given credentials match the network type
    ///
    /// Fails with `WrongNetworkType` if they do not.
    pub fn check_creds(&self, creds: &WirelessCreds<'_>) -> Result<(), NetworksError> {
        match creds {
            WirelessCreds::Wifi { .. } if matches!(self, NetworkType::Wifi) => Ok(()),
            WirelessCreds::Thread { .. } if matches!(self, NetworkType::Thread) => Ok(()),
            _ => Err(NetworksErrorCode::WrongNetworkType.into()),
        }
    }
}

/// Wireless credentials used for connecting to a network
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub enum WirelessCreds<'a> {
    /// WiFi credentials
    Wifi { ssid: &'a [u8], pass: &'a [u8] },
    /// Thread credentials
    Thread { dataset_tlv: &'a [u8] },
}

impl WirelessCreds<'_> {
    /// Return the network ID of the credentials
    /// For Wifi networks, this is the SSID
    /// For Thread networks, this is the extended PAN ID
    ///
    /// Fails with `InvalidValue` for a Thread dataset without an extended PAN ID.
    pub fn id(&self) -> Result<&[u8], NetworksError> {
        match self {
            WirelessCreds::Wifi { ssid, .. } => Ok(ssid),
            WirelessCreds::Thread { dataset_tlv } => ThreadTLV::new(dataset_tlv).ext_pan_id(),
        }
    }
}

impl fmt::Display for WirelessCreds<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WirelessCreds::Wifi { ssid, .. } => write!(
                f,
                "SSID({})",
                core::str::from_utf8(ssid).ok().unwrap_or("???")
            ),
            WirelessCreds::Thread { dataset_tlv } => write!(
                f,
                "ExtEpanId({:?})",
                ThreadTLV::new(dataset_tlv).ext_pan_id().ok().unwrap_or(&[])
            ),
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for WirelessCreds<'_> {
    fn format(&self, fmt: defmt::Formatter) {
        match self {
            WirelessCreds::Wifi { ssid, .. } => defmt::write!(
                fmt,
                "SSID({})",
                core::str::from_utf8(ssid).ok().unwrap_or("???")
            ),
            WirelessCreds::Thread { dataset_tlv } => defmt::write!(
                fmt,
                "ExtEpanId({:?})",
                ThreadTLV::new(dataset_tlv).ext_pan_id().ok().unwrap_or(&[])
            ),
        }
    }
}

rs_matter_utils::error_type!(
    /// The error of the stored networks: the [`Networks`] trait and its helpers.
    pub NetworksError, NetworksErrorCode
);

/// The errors of the stored networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NetworksErrorCode {
    /// No network has that ID.
    NetworkIdNotFound,
    /// A network with that ID exists already.
    DuplicateNetworkId,
    /// The index is past the end of the list of networks.
    OutOfRange,
    /// The list of networks is full.
    BoundsExceeded,
    /// The credentials are not of the network type of the store, or the store
    /// cannot change, e.g. the one of an Ethernet node.
    WrongNetworkType,
    /// A Thread dataset has no extended PAN ID, or the stored networks cannot
    /// be decoded.
    InvalidValue,
    /// The networks do not fit in the buffer they are saved into.
    BufferTooSmall,
    /// Loading, storing or removing the networks failed.
    Persist(PersistErrorCode),
}

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `NetworksError`.
//
// Each code maps to the legacy code that was raised for the same failure, so
// that the status a peer gets stays as it was.
impl From<NetworksErrorCode> for ErrorCode {
    fn from(value: NetworksErrorCode) -> Self {
        match value {
            NetworksErrorCode::NetworkIdNotFound => ErrorCode::NotFound,
            NetworksErrorCode::DuplicateNetworkId
            | NetworksErrorCode::OutOfRange
            | NetworksErrorCode::BoundsExceeded
            | NetworksErrorCode::InvalidValue => ErrorCode::InvalidData,
            NetworksErrorCode::WrongNetworkType => ErrorCode::InvalidAction,
            NetworksErrorCode::BufferTooSmall => ErrorCode::BufferTooSmall,
            NetworksErrorCode::Persist(code) => code.into(),
        }
    }
}

impl From<PersistErrorCode> for NetworksErrorCode {
    fn from(value: PersistErrorCode) -> Self {
        Self::Persist(value)
    }
}

// A storage error keeps its code.
rs_matter_utils::error_from!(PersistError => NetworksError);

// The networks are encoded as TLV when they are saved, and decoded when they
// are loaded. With `alloc` and `backtrace`, the `TlvError` is kept as the
// source.
rs_matter_utils::error_from!(TlvError => NetworksError, |err| {
    let code = match err.code() {
        TlvErrorCode::NoSpace => NetworksErrorCode::BufferTooSmall,
        _ => NetworksErrorCode::InvalidValue,
    };

    err.convert(code).into()
});

/// For the cluster handlers of `rs-matter-dm`: each code becomes the status
/// that the peer gets for it.
///
/// The commands of the Network Commissioning cluster answer some codes with a
/// status code of their cluster, e.g. `NetworkIdNotFound`. Those codes become
/// `NOT_FOUND` or `FAILURE` here: the handlers pick the cluster's status code
/// before they convert.
impl From<NetworksErrorCode> for DmErrorCode {
    fn from(value: NetworksErrorCode) -> Self {
        let status = match value {
            NetworksErrorCode::NetworkIdNotFound => ImStatusErrorCode::NotFound,
            NetworksErrorCode::WrongNetworkType => ImStatusErrorCode::InvalidAction,
            NetworksErrorCode::Persist(PersistErrorCode::NoSpace) => {
                ImStatusErrorCode::ResourceExhausted
            }
            NetworksErrorCode::DuplicateNetworkId
            | NetworksErrorCode::OutOfRange
            | NetworksErrorCode::BoundsExceeded
            | NetworksErrorCode::InvalidValue
            | NetworksErrorCode::BufferTooSmall
            | NetworksErrorCode::Persist(_) => ImStatusErrorCode::Failure,
        };

        DmErrorCode::Status(status)
    }
}

// With `alloc` and `backtrace`, the `NetworksError` is kept as the source.
rs_matter_utils::error_from!(NetworksError => DmError);

/// Trait for managing networks' credentials storage
pub trait Networks: MaybeSendSync {
    /// Return the maximum number of networks supported by the implementation
    ///
    /// For `NetworkType::Ethernet` this method should always return 1
    fn max_networks(&self) -> Result<u8, NetworksError>;

    /// Iterate over the networks recorded in the implementation and call the provided function for each network
    ///
    /// The function returns `ControlFlow::Break` to stop the iteration. It does not return an error.
    /// If the work in it can fail, keep the error in a variable outside it, return
    /// `ControlFlow::Break`, and handle the error after this call returns.
    fn networks(&self, f: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), NetworksError>;

    /// Get the credentials for the given network ID by calling the provided function
    ///
    /// For `NetworkType::Ethernet` this method should always fail with an error.
    ///
    /// The function will be called with the credentials for the network ID, if it is found. It does not
    /// return an error. If the work in it can fail, keep the error in a variable outside it, and handle
    /// the error after this call returns.
    ///
    /// Return the index of the network ID if found, or an error if not found.
    fn creds(
        &self,
        network_id: &[u8],
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<u8, NetworksError>;

    /// Return the next credentials after the ones corresponding to the given network ID by calling the provided function
    ///
    /// For `NetworkType::Ethernet` this method should always fail with an error.
    ///
    /// If the network ID is `None` or credentials with the provided network ID cannot be found,
    /// the first credentials will be returned.
    ///
    /// If the credentials corresponding to the network ID are the last ones recorded in the `Networks` trait implementation,
    /// the method will wrap-over and will return the first credentials or even the same credentials again if there is only one
    /// recorded network.
    ///
    /// The function does not return an error. If the work in it can fail, keep the error in a variable
    /// outside it, and handle the error after this call returns.
    ///
    /// Return `true` if the credentials were found, `false` otherwise.
    fn next_creds(
        &self,
        last_network_id: Option<&[u8]>,
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<bool, NetworksError>;

    /// Return whether the network interface is enabled
    fn enabled(&self) -> Result<bool, NetworksError>;

    /// Set the network interface enabled or disabled
    fn set_enabled(&mut self, enabled: bool) -> Result<(), NetworksError>;

    /// Add or update the credentials for the given network ID
    ///
    /// For `NetworkType::Ethernet` this method should always fail with an error.
    ///
    /// The network ID is derived from the credentials.
    ///
    /// Return the index of the network ID if it was added or updated, or an error if the operation failed.
    fn add_or_update(&mut self, creds: &WirelessCreds<'_>) -> Result<u8, NetworksError>;

    /// Reorder the network with the given index
    ///
    /// For `NetworkType::Ethernet` this method should always fail with an error.
    ///
    /// The index is the new index of the network ID.
    ///
    /// Return the index of the network ID if it was reordered, or an error if the operation failed.
    fn reorder(&mut self, index: u8, network_id: &[u8]) -> Result<u8, NetworksError>;

    /// Remove the network with the given network ID
    ///
    /// For `NetworkType::Ethernet` this method should always fail with an error.
    ///
    /// Return the index of the network ID if it was removed, or an error if the operation failed.
    fn remove(&mut self, network_id: &[u8]) -> Result<u8, NetworksError>;

    /// Return whether the networks store is in "managed" state.
    ///
    /// Managed means: the store holds *committed* operational network
    /// configuration, and the operational connectivity manager
    /// (`WirelessMgr`) may act on it. The store starts unmanaged (never
    /// commissioned, empty), and temporarily *becomes* unmanaged again while
    /// network changes are staged under an armed fail-safe (any successful
    /// `AddOrUpdate*Network` / `RemoveNetwork` / `ReorderNetwork` /
    /// `ConnectNetwork` flips it to `false`) - during such a window the
    /// commissioner drives connectivity explicitly, and the manager must
    /// stand down.
    ///
    /// The state comes back to managed on either exit from the window:
    /// - commit: `CommissioningComplete` calls `set_managed(true)` and
    ///   persists the store;
    /// - revert: the fail-safe expiry reloads the persisted store, which
    ///   always carries the committed - hence managed - state.
    ///
    /// Note that a window which stages no network changes (e.g. opened only
    /// to commission an additional fabric) leaves the store managed, so
    /// connectivity maintenance of the operational network continues
    /// throughout - matching CHIP's behavior.
    fn managed(&self) -> Result<bool, NetworksError>;

    /// Set the managed state of the networks store (see `managed`).
    fn set_managed(&mut self, managed: bool) -> Result<(), NetworksError>;

    /// Reset the networks to the initial state, removing all recorded network credentials
    fn reset(&mut self) -> Result<(), NetworksError>;

    /// Load the networks' credentials from the given data
    fn load(&mut self, data: &[u8]) -> Result<(), NetworksError>;

    /// Save the networks' credentials into the given buffer and return the number of bytes written
    /// or `None` if the networks do not need persistence.
    fn save(&self, buf: &mut [u8]) -> Result<Option<usize>, NetworksError>;

    /// Return the type of the networks the store holds, if it knows it.
    ///
    /// The default implementation returns `None`.
    fn net_type(&self) -> Option<NetworkType> {
        None
    }
}

impl<T> Networks for &mut T
where
    T: Networks,
{
    fn max_networks(&self) -> Result<u8, NetworksError> {
        (**self).max_networks()
    }

    fn networks(&self, f: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), NetworksError> {
        (**self).networks(f)
    }

    fn creds(
        &self,
        network_id: &[u8],
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<u8, NetworksError> {
        (**self).creds(network_id, f)
    }

    fn next_creds(
        &self,
        last_network_id: Option<&[u8]>,
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<bool, NetworksError> {
        (**self).next_creds(last_network_id, f)
    }

    fn enabled(&self) -> Result<bool, NetworksError> {
        (**self).enabled()
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), NetworksError> {
        (*self).set_enabled(enabled)
    }

    fn add_or_update(&mut self, creds: &WirelessCreds<'_>) -> Result<u8, NetworksError> {
        (*self).add_or_update(creds)
    }

    fn reorder(&mut self, index: u8, network_id: &[u8]) -> Result<u8, NetworksError> {
        (*self).reorder(index, network_id)
    }

    fn remove(&mut self, network_id: &[u8]) -> Result<u8, NetworksError> {
        (*self).remove(network_id)
    }

    fn managed(&self) -> Result<bool, NetworksError> {
        (**self).managed()
    }

    fn set_managed(&mut self, managed: bool) -> Result<(), NetworksError> {
        (**self).set_managed(managed)
    }

    fn reset(&mut self) -> Result<(), NetworksError> {
        (**self).reset()
    }

    fn load(&mut self, data: &[u8]) -> Result<(), NetworksError> {
        (**self).load(data)
    }

    fn save(&self, buf: &mut [u8]) -> Result<Option<usize>, NetworksError> {
        (**self).save(buf)
    }

    fn net_type(&self) -> Option<NetworkType> {
        (**self).net_type()
    }
}

impl Networks for &mut dyn Networks {
    fn max_networks(&self) -> Result<u8, NetworksError> {
        (**self).max_networks()
    }

    fn networks(&self, f: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), NetworksError> {
        (**self).networks(f)
    }

    fn creds(
        &self,
        network_id: &[u8],
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<u8, NetworksError> {
        (**self).creds(network_id, f)
    }

    fn next_creds(
        &self,
        last_network_id: Option<&[u8]>,
        f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<bool, NetworksError> {
        (**self).next_creds(last_network_id, f)
    }

    fn enabled(&self) -> Result<bool, NetworksError> {
        (**self).enabled()
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), NetworksError> {
        (**self).set_enabled(enabled)
    }

    fn add_or_update(&mut self, creds: &WirelessCreds<'_>) -> Result<u8, NetworksError> {
        (**self).add_or_update(creds)
    }

    fn reorder(&mut self, index: u8, network_id: &[u8]) -> Result<u8, NetworksError> {
        (**self).reorder(index, network_id)
    }

    fn remove(&mut self, network_id: &[u8]) -> Result<u8, NetworksError> {
        (**self).remove(network_id)
    }

    fn managed(&self) -> Result<bool, NetworksError> {
        (**self).managed()
    }

    fn set_managed(&mut self, managed: bool) -> Result<(), NetworksError> {
        (**self).set_managed(managed)
    }

    fn reset(&mut self) -> Result<(), NetworksError> {
        (**self).reset()
    }

    fn load(&mut self, data: &[u8]) -> Result<(), NetworksError> {
        (**self).load(data)
    }

    fn save(&self, buf: &mut [u8]) -> Result<Option<usize>, NetworksError> {
        (**self).save(buf)
    }

    fn net_type(&self) -> Option<NetworkType> {
        (**self).net_type()
    }
}

/// A `Networks` implementation with no networks, which refuses to record any.
pub struct DummyNetworks;

impl Networks for DummyNetworks {
    fn max_networks(&self) -> Result<u8, NetworksError> {
        Ok(0)
    }

    fn networks(&self, _f: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), NetworksError> {
        Ok(())
    }

    fn creds(
        &self,
        _network_id: &[u8],
        _f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<u8, NetworksError> {
        Err(NetworksErrorCode::NetworkIdNotFound.into())
    }

    fn next_creds(
        &self,
        _last_network_id: Option<&[u8]>,
        _f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<bool, NetworksError> {
        Ok(false)
    }

    fn enabled(&self) -> Result<bool, NetworksError> {
        Ok(false)
    }

    fn set_enabled(&mut self, _enabled: bool) -> Result<(), NetworksError> {
        Ok(())
    }

    fn add_or_update(&mut self, _creds: &WirelessCreds<'_>) -> Result<u8, NetworksError> {
        Err(NetworksErrorCode::WrongNetworkType.into())
    }

    fn reorder(&mut self, _index: u8, _network_id: &[u8]) -> Result<u8, NetworksError> {
        Err(NetworksErrorCode::WrongNetworkType.into())
    }

    fn remove(&mut self, _network_id: &[u8]) -> Result<u8, NetworksError> {
        Err(NetworksErrorCode::WrongNetworkType.into())
    }

    fn managed(&self) -> Result<bool, NetworksError> {
        Ok(false)
    }

    fn set_managed(&mut self, _managed: bool) -> Result<(), NetworksError> {
        Ok(())
    }

    fn reset(&mut self) -> Result<(), NetworksError> {
        Ok(())
    }

    fn load(&mut self, _data: &[u8]) -> Result<(), NetworksError> {
        Ok(())
    }

    fn save(&self, _buf: &mut [u8]) -> Result<Option<usize>, NetworksError> {
        Ok(None)
    }
}

/// Reload the committed networks of `networks` from `kv`, where they are
/// persisted under `key`; reset the store if nothing is persisted, or if what
/// is cannot be loaded.
pub fn load_networks<N, K>(mut networks: N, key: u16, kv: K) -> Result<(), NetworksError>
where
    N: Networks,
    K: KvBlobStoreAccess,
{
    let loaded = Persist::new(kv).load(key, |data| networks.load(data))?;

    // A load that failed may have stopped half-way
    match loaded {
        Some(()) => Ok(()),
        None => Ok(networks.reset()?),
    }
}

/// Persist `networks` into `kv`, under `key`.
pub fn store_networks<N, K>(networks: N, key: u16, kv: K) -> Result<(), NetworksError>
where
    N: Networks,
    K: KvBlobStoreAccess,
{
    let mut persist = Persist::new(kv);

    persist.store(key, |buf| networks.save(buf))?;

    // TODO: `Persist::run` returns the legacy `Error` until it is converted.
    persist.run().map_err(|err| -> NetworksError {
        err.convert(NetworksErrorCode::Persist(PersistErrorCode::Io))
            .into()
    })
}

/// Reset `networks` and remove what is persisted for it in `kv`, under `key`.
pub fn remove_networks<N, K>(mut networks: N, key: u16, kv: K) -> Result<(), NetworksError>
where
    N: Networks,
    K: KvBlobStoreAccess,
{
    networks.reset()?;

    // Strict, as credentials surviving a factory reset must not go unreported
    let mut persist = Persist::strict(kv);

    persist.remove(key)?;

    // TODO: `Persist::run` returns the legacy `Error` until it is converted.
    persist.run().map_err(|err| -> NetworksError {
        err.convert(NetworksErrorCode::Persist(PersistErrorCode::Io))
            .into()
    })
}

/// A simple Thread TLV reader
#[derive(Debug, Copy, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ThreadTLV<'a>(&'a [u8]);

impl<'a> ThreadTLV<'a> {
    /// Create a new `ThreadTLV` instance with the given TLV data
    pub const fn new(tlv: &'a [u8]) -> Self {
        Self(tlv)
    }

    /// Get the Extended PAN ID from the operational dataset
    ///
    /// Fails with `InvalidValue` if the dataset has none.
    pub fn ext_pan_id(&mut self) -> Result<&'a [u8], NetworksError> {
        const EXT_PAN_ID: u8 = 2;

        let ext_pan_id =
            self.find_map(|(tlv_type, tlv_value)| (tlv_type == EXT_PAN_ID).then_some(tlv_value));

        let Some(ext_pan_id) = ext_pan_id else {
            return Err(NetworksErrorCode::InvalidValue.into());
        };

        Ok(ext_pan_id)
    }

    /// Get the next TLV from the data
    ///
    /// Returns `Some` with the TLV type and value if there is a TLV available,
    /// otherwise returns `None`.
    pub fn next_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        const LONG_VALUE_ID: u8 = 255;

        // Adopted from here:
        // https://github.com/openthread/openthread/blob/main/tools/tcat_ble_client/tlv/tlv.py

        let mut slice = self.0;

        (slice.len() >= 2).then_some(())?;

        let tlv_type = slice[0];
        slice = &slice[1..];

        let tlv_len_size = if slice[0] == LONG_VALUE_ID {
            slice = &slice[1..];
            3
        } else {
            1
        };

        (slice.len() >= tlv_len_size).then_some(())?;

        let tlv_len = if tlv_len_size == 1 {
            slice[0] as usize
        } else {
            u32::from_be_bytes([0, slice[0], slice[1], slice[2]]) as usize
        };

        slice = &slice[tlv_len_size..];
        (slice.len() >= tlv_len).then_some(())?;

        let tlv_value = &slice[..tlv_len];

        slice = &slice[tlv_len..];

        self.0 = slice;

        Some((tlv_type, tlv_value))
    }
}

impl<'a> Iterator for ThreadTLV<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        self.next_tlv()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    mod error {
        use crate::dm::{DmError, DmErrorCode};
        use crate::error::ErrorCode;
        use crate::im::ImStatusErrorCode;
        use crate::persist::{PersistError, PersistErrorCode};
        use crate::tlv::{TlvError, TlvErrorCode};

        use super::super::{NetworksError, NetworksErrorCode};

        #[test]
        fn code_is_one_byte() {
            // `Persist` is the only variant with data, so the compiler can give
            // the other codes values that the storage codes do not use
            assert_eq!(core::mem::size_of::<NetworksErrorCode>(), 1);
        }

        #[test]
        fn dm_error_has_the_status_of_the_legacy_code() {
            let codes = [
                NetworksErrorCode::NetworkIdNotFound,
                NetworksErrorCode::DuplicateNetworkId,
                NetworksErrorCode::OutOfRange,
                NetworksErrorCode::BoundsExceeded,
                NetworksErrorCode::WrongNetworkType,
                NetworksErrorCode::InvalidValue,
                NetworksErrorCode::BufferTooSmall,
                NetworksErrorCode::Persist(PersistErrorCode::NoSpace),
                NetworksErrorCode::Persist(PersistErrorCode::BufferTooSmall),
                NetworksErrorCode::Persist(PersistErrorCode::Io),
                NetworksErrorCode::Persist(PersistErrorCode::InvalidValue),
            ];

            for code in codes {
                let status = ImStatusErrorCode::from(ErrorCode::from(code));

                assert_eq!(
                    DmError::from(NetworksError::from(code)).code(),
                    DmErrorCode::Status(status)
                );
            }
        }

        #[test]
        fn persist_and_tlv_errors_convert() {
            let code = |err: NetworksError| err.code();

            assert_eq!(
                code(PersistError::new(PersistErrorCode::Io).into()),
                NetworksErrorCode::Persist(PersistErrorCode::Io)
            );
            assert_eq!(
                code(TlvError::new(TlvErrorCode::NoSpace).into()),
                NetworksErrorCode::BufferTooSmall
            );
            assert_eq!(
                code(TlvError::new(TlvErrorCode::TypeMismatch).into()),
                NetworksErrorCode::InvalidValue
            );
        }
    }
}
