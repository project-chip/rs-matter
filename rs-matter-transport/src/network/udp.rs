/*
 *
 *    Copyright (c) 2024-2027 Project CHIP Authors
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

#![cfg(all(feature = "std", feature = "async-io"))]

//! UDP transport implementation for async-io

use crate::network::{NetworkError, NetworkErrorCode};

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
#[cfg(windows)]
use std::net::{SocketAddr, SocketAddrV6};

use async_io::Async;

use crate::network::Address;

use super::{NetworkMulticast, NetworkReceive, NetworkSend};

impl NetworkSend for &Async<UdpSocket> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), NetworkError> {
        let addr = addr.udp().ok_or(NetworkErrorCode::NoNetworkInterface)?;

        // Windows only accepts IPv4 destinations in IPv4-mapped form on an IPv6 socket
        #[cfg(windows)]
        let addr = match addr {
            SocketAddr::V4(v4) if self.get_ref().local_addr()?.is_ipv6() => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
            other => other,
        };

        Async::<UdpSocket>::send_to(self, data, addr).await?;

        Ok(())
    }
}

impl NetworkReceive for &Async<UdpSocket> {
    async fn wait_available(&mut self) -> Result<(), NetworkError> {
        Async::<UdpSocket>::readable(self).await?;

        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        // Windows reports an ICMP "port unreachable" for an earlier send as an error of
        // the next receive; the socket itself is fine
        #[cfg(windows)]
        let (len, addr) = loop {
            match Async::<UdpSocket>::recv_from(self, buffer).await {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                result => break result?,
            }
        };

        #[cfg(not(windows))]
        let (len, addr) = Async::<UdpSocket>::recv_from(self, buffer).await?;

        Ok((len, Address::Udp(addr)))
    }
}

impl NetworkMulticast for &Async<UdpSocket> {
    async fn join(&mut self, addr: IpAddr) -> Result<(), NetworkError> {
        match addr {
            IpAddr::V6(addr) => self.get_ref().join_multicast_v6(&addr, 0)?,
            IpAddr::V4(addr) => self
                .get_ref()
                .join_multicast_v4(&addr, &Ipv4Addr::UNSPECIFIED)?, // Listen on all interfaces
        }

        Ok(())
    }

    async fn leave(&mut self, addr: IpAddr) -> Result<(), NetworkError> {
        match addr {
            IpAddr::V6(addr) => self.get_ref().leave_multicast_v6(&addr, 0)?,
            IpAddr::V4(addr) => self
                .get_ref()
                .leave_multicast_v4(&addr, &Ipv4Addr::UNSPECIFIED)?, // Listen on all interfaces
        }

        Ok(())
    }
}
