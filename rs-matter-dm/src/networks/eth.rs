/*
 *
 *    Copyright (c) 2025-2026 Project CHIP Authors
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

//! This module contains the `Networks` trait implementation and the `NetCtl` trait implementation for Ethernet.

use core::future::pending;
use core::ops::ControlFlow;

use crate::dm::clusters::net_comm::{
    self, NetCtl, NetCtlError, NetCtlStatus, NetworkCommissioningStatusEnum, NetworkScanInfo,
    NetworkType, NetworksError, NetworksErrorCode, WirelessCreds,
};
use crate::dm::clusters::wifi_diag::WirelessDiag;
use crate::dm::networks::NetChangeNotif;
use crate::error::{Error, ErrorCode};
use crate::utils::sync::MaybeSend;

/// A fixed `Networks` trait implementation for Ethernet.
///
/// Ethernet does not need to manage networks, so it always reports 1 network
/// and returns an error when trying to add or update networks.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct EthNetwork<'a> {
    network_id: &'a str,
}

impl<'a> EthNetwork<'a> {
    /// The network ID used by [`Self::new_default`] and [`EthNetCtl::new_default`].
    pub const DEFAULT_ID: &'static str = "eth";

    /// Create a new `EthNetwork` instance with a default network ID.
    pub const fn new_default() -> Self {
        Self::new(Self::DEFAULT_ID)
    }

    /// Create a new `EthNetwork` instance.
    pub const fn new(network_id: &'a str) -> Self {
        Self { network_id }
    }
}

impl net_comm::Networks for EthNetwork<'_> {
    fn max_networks(&self) -> Result<u8, NetworksError> {
        Ok(1)
    }

    fn networks(&self, f: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), NetworksError> {
        // One network: whether `f` stops does not matter
        let _ = f(self.network_id.as_bytes());

        Ok(())
    }

    fn creds(
        &self,
        _network_id: &[u8],
        _f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<u8, NetworksError> {
        Err(NetworksErrorCode::WrongNetworkType.into())
    }

    fn next_creds(
        &self,
        _last_network_id: Option<&[u8]>,
        _f: &mut dyn FnMut(&WirelessCreds),
    ) -> Result<bool, NetworksError> {
        Err(NetworksErrorCode::WrongNetworkType.into())
    }

    fn enabled(&self) -> Result<bool, NetworksError> {
        Ok(true)
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), NetworksError> {
        if enabled {
            Ok(())
        } else {
            Err(NetworksErrorCode::WrongNetworkType.into())
        }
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
        Ok(true)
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

    fn net_type(&self) -> Option<NetworkType> {
        Some(NetworkType::Ethernet)
    }
}

/// A `net_comm::NetCtl` implementation for Ethernet that errors out on all methods.
///
/// The network ID it reports as `LastNetworkID` must match the one served by the
/// [`EthNetwork`] paired with it, as the two together describe a single wired
/// interface. Both default to [`EthNetwork::DEFAULT_ID`], so a custom ID has to
/// be given to both.
pub struct EthNetCtl<'a> {
    network_id: &'a str,
}

impl<'a> EthNetCtl<'a> {
    /// Create a new `EthNetCtl` instance with a default network ID.
    pub const fn new_default() -> Self {
        Self::new(EthNetwork::DEFAULT_ID)
    }

    /// Create a new `EthNetCtl` instance.
    pub const fn new(network_id: &'a str) -> Self {
        Self { network_id }
    }
}

impl NetCtl for EthNetCtl<'_> {
    fn net_type(&self) -> NetworkType {
        NetworkType::Ethernet
    }

    async fn scan<F>(&self, _network: Option<&[u8]>, _f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(&NetworkScanInfo) -> Result<(), Error> + MaybeSend,
    {
        Err(NetCtlError::Other(ErrorCode::InvalidAction.into()))
    }

    async fn connect(&self, _creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
        Err(NetCtlError::Other(ErrorCode::InvalidAction.into()))
    }
}

impl NetCtlStatus for EthNetCtl<'_> {
    fn last_networking_status(&self) -> Result<Option<NetworkCommissioningStatusEnum>, Error> {
        // The wired interface is up whenever this can be read at all, so the
        // last (implicit) network operation is always a successful one.
        Ok(Some(NetworkCommissioningStatusEnum::Success))
    }

    fn last_network_id<F, R>(&self, f: F) -> Result<R, Error>
    where
        F: FnOnce(Option<&[u8]>) -> Result<R, Error>,
    {
        f(Some(self.network_id.as_bytes()))
    }

    fn last_connect_error_value(&self) -> Result<Option<i32>, Error> {
        Ok(None)
    }
}

impl WirelessDiag for EthNetCtl<'_> {
    fn connected(&self) -> Result<bool, Error> {
        // The wired interface is up whenever this can be asked at all
        Ok(true)
    }
}

impl NetChangeNotif for EthNetCtl<'_> {
    async fn wait_changed(&self) {
        pending().await
    }
}
