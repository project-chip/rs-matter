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

//! mDNS responder helpers for integration tests.
//!
//! Mirrors `examples/src/common/mdns.rs` with two additions needed when device
//! and controller share the same host (as in in-process tests):
//!
//! - `SO_REUSEPORT`: lets both the device's mDNS socket and the controller's
//!   discovery socket bind to port 5353 simultaneously.
//! - Multicast loopback (`IP_MULTICAST_LOOP` / `IPV6_MULTICAST_LOOP`): ensures
//!   multicast packets sent by the device are received by the controller on the
//!   same host.

use rs_matter::transport::network::mdns::{DottedName, MdnsRemoteService};
use rs_matter::transport::network::{IpAddr, MatterRemoteService, SocketAddrV6};
use rs_matter::utils::storage::String;
use rs_matter::Matter;
use rs_matter::{crypto::Crypto, error::Error};

#[allow(unused)]
pub async fn run_mdns<C: Crypto>(matter: &Matter<'_>, crypto: C) -> Result<(), Error> {
    #[cfg(feature = "astro-dnssd")]
    rs_matter::transport::network::mdns::astro::AstroMdns::new()
        .run(matter)
        .await?;

    #[cfg(all(feature = "zeroconf", not(feature = "astro-dnssd")))]
    rs_matter::transport::network::mdns::zeroconf::ZeroconfMdns::new()
        .run(matter)
        .await?;

    // Both `avahi` and `resolve` modules are compiled under the single `zbus`
    // feature (there are no separate `avahi`/`resolve` features in rs-matter).
    // Avahi is the better default: systemd-resolved requires extra daemon
    // configuration while Avahi runs out-of-the-box on most Linux distros.
    #[cfg(all(
        feature = "zbus",
        not(any(feature = "zeroconf", feature = "astro-dnssd"))
    ))]
    rs_matter::transport::network::mdns::avahi::AvahiMdns::new(
        rs_matter::utils::zbus::Connection::system().await.unwrap(),
    )
    .run(matter)
    .await?;

    #[cfg(not(any(feature = "zbus", feature = "zeroconf", feature = "astro-dnssd")))]
    run_builtin_mdns(matter, crypto).await?;

    Ok(())
}

#[allow(unused)]
async fn run_builtin_mdns<C: Crypto>(matter: &Matter<'_>, crypto: C) -> Result<(), Error> {
    use std::net::UdpSocket;

    use log::info;
    use socket2::{Domain, Protocol, Socket, Type};

    use rs_matter::transport::network::{Ipv4Addr, Ipv6Addr};

    #[cfg(unix)]
    #[inline(never)]
    fn initialize_network() -> Result<(Ipv4Addr, Vec<Ipv6Addr>, u32), Error> {
        use log::error;
        use nix::{net::if_::InterfaceFlags, sys::socket::SockaddrIn6};
        use rs_matter::error::ErrorCode;

        let interfaces = || {
            nix::ifaddrs::getifaddrs().unwrap().filter(|ia| {
                ia.flags
                    .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_BROADCAST)
                    && !ia
                        .flags
                        .intersects(InterfaceFlags::IFF_LOOPBACK | InterfaceFlags::IFF_POINTOPOINT)
            })
        };

        let (iname, ip, ipv6) = interfaces()
            .filter_map(|ia| {
                ia.address
                    .and_then(|addr| addr.as_sockaddr_in6().map(SockaddrIn6::ip))
                    .map(|ipv6| (ia.interface_name, ipv6))
            })
            .filter_map(|(iname, ipv6)| {
                interfaces()
                    .filter(|ia2| ia2.interface_name == iname)
                    .find_map(|ia2| {
                        ia2.address
                            .and_then(|addr| addr.as_sockaddr_in().map(|addr| addr.ip()))
                            .map(|ip: std::net::Ipv4Addr| (iname.clone(), ip, ipv6))
                    })
            })
            .next()
            .ok_or_else(|| {
                error!("Cannot find network interface suitable for mDNS broadcasting");
                ErrorCode::StdIoError
            })?;

        // Advertise *every* IPv6 address configured on the chosen interface, not
        // only the one that got the interface selected: a node has to publish an
        // AAAA record for each address it accepts Matter messages on.
        let mut ipv6_addrs: Vec<Ipv6Addr> = vec![ipv6.octets().into()];

        for ia in interfaces().filter(|ia| ia.interface_name == iname) {
            if let Some(other) = ia
                .address
                .and_then(|addr| addr.as_sockaddr_in6().map(SockaddrIn6::ip))
            {
                let addr: Ipv6Addr = other.octets().into();

                if !ipv6_addrs.contains(&addr) {
                    ipv6_addrs.push(addr);
                }
            }
        }

        info!("Will use network interface {iname} with {ip} / {ipv6_addrs:?} for mDNS");

        Ok((ip.octets().into(), ipv6_addrs, 0 as _))
    }

    // The same choice as on Unix, with `if-addrs`, as `nix` has no interface list
    // on Windows. The IPv6 multicast join there needs the index of the interface.
    #[cfg(windows)]
    #[inline(never)]
    fn initialize_network() -> Result<(Ipv4Addr, Vec<Ipv6Addr>, u32), Error> {
        use std::net::IpAddr;

        use log::error;
        use rs_matter::error::ErrorCode;

        let interfaces = if_addrs::get_if_addrs()
            .map_err(|_| ErrorCode::StdIoError)?
            .into_iter()
            .filter(|ia| {
                ia.oper_status == if_addrs::IfOperStatus::Up && !ia.is_loopback() && !ia.is_p2p
            })
            .collect::<Vec<_>>();

        let (iname, ip, index) = interfaces
            .iter()
            .filter(|ia| ia.ip().is_ipv6())
            .find_map(|ia| {
                interfaces
                    .iter()
                    .filter(|ia2| ia2.name == ia.name)
                    .find_map(|ia2| match ia2.ip() {
                        IpAddr::V4(ip) => Some((ia.name.clone(), ip, ia.index.unwrap_or(0))),
                        IpAddr::V6(_) => None,
                    })
            })
            .ok_or_else(|| {
                error!("Cannot find network interface suitable for mDNS broadcasting");
                ErrorCode::StdIoError
            })?;

        // Every IPv6 address of the interface, as on Unix
        let ipv6_addrs = interfaces
            .iter()
            .filter(|ia| ia.name == iname)
            .filter_map(|ia| match ia.ip() {
                IpAddr::V6(ipv6) => Some(Ipv6Addr::from(ipv6.octets())),
                IpAddr::V4(_) => None,
            })
            .collect::<Vec<_>>();

        info!("Will use network interface {iname} (#{index}) with {ip} / {ipv6_addrs:?} for mDNS");

        Ok((ip.octets().into(), ipv6_addrs, index))
    }

    let (ipv4_addr, ipv6_addrs, interface) = initialize_network()?;

    use rs_matter::transport::network::mdns::builtin::{BuiltinMdns, Host};
    use rs_matter::transport::network::mdns::{
        MDNS_IPV4_BROADCAST_ADDR, MDNS_IPV6_BROADCAST_ADDR, MDNS_SOCKET_DEFAULT_BIND_ADDR,
    };

    let mut socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    // SO_REUSEPORT: allows the controller's discovery socket to also bind to
    // port 5353 when device and controller run in the same process.
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_only_v6(false)?;
    // Multicast loopback: ensures the device's mDNS advertisements are
    // received by the controller socket on the same host.
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_loop_v6(true)?;
    socket.bind(&MDNS_SOCKET_DEFAULT_BIND_ADDR.into())?;
    let socket = async_io::Async::<UdpSocket>::new_nonblocking(socket.into())?;

    socket
        .get_ref()
        .join_multicast_v6(&MDNS_IPV6_BROADCAST_ADDR, interface)?;
    socket
        .get_ref()
        .join_multicast_v4(&MDNS_IPV4_BROADCAST_ADDR, &ipv4_addr)?;

    Ok(BuiltinMdns::new()
        .run(
            &socket,
            &socket,
            &Host {
                hostname: "rs-matter-test",
                ip: ipv4_addr,
                ipv6: &ipv6_addrs,
            },
            Some(ipv4_addr),
            Some(interface),
            matter,
            crypto,
        )
        .await?)
}

/// Answer operational mDNS resolve requests from a fixed `node_id -> address`
/// table, standing in for a real mDNS backend.
///
/// Tests drive commissioning phase 2 (and anything else that resolves a peer)
/// against devices at addresses they already know, but the production code path
/// deliberately goes through discovery rather than taking a known address. This
/// closes that gap without binding port 5353 on a real interface, which would
/// make the tests depend on the host's network and on no other responder
/// running.
///
/// Never returns - run it concurrently with whatever drives the resolves, e.g.
/// `select(work, stub_mdns_resolver(matter, &table))`.
#[allow(unused)]
pub async fn stub_mdns_resolver(matter: &Matter<'_>, table: &[(u64, SocketAddrV6)]) -> ! {
    stub_mdns_resolver_txt(matter, table, "").await
}

/// [`stub_mdns_resolver`], additionally advertising a `T` TXT value.
///
/// `T` is the TCP-support bitmap (bit 1 = client, bit 2 = server), so `"6"`
/// makes the stubbed peer look TCP-capable and `""` omits the key entirely, as a
/// node without TCP support does. It gates whether a
/// [`TransportPreference::LargePayload`](rs_matter::transport::TransportPreference)
/// request is allowed to establish over TCP.
#[allow(unused)]
pub async fn stub_mdns_resolver_txt(
    matter: &Matter<'_>,
    table: &[(u64, SocketAddrV6)],
    tcp: &str,
) -> ! {
    let responder = matter.transport().mdns_responder();

    loop {
        let service = responder.wait_resolve_request().await;

        let MatterRemoteService::Operational { node_id, .. } = &service else {
            continue;
        };

        let Some((_, sock)) = table.iter().find(|(id, _)| id == node_id) else {
            continue;
        };

        let mut name = String::<128>::new();
        service.instance_name(&mut name);

        matter.transport().try_deposit_mdns_resolve(
            &MdnsRemoteService {
                instance_name: DottedName(name.as_str()),
                port: Some(sock.port()),
                addrs: core::iter::once(IpAddr::V6(*sock.ip())),
                txt: (!tcp.is_empty()).then_some(("T", tcp)).into_iter(),
                scope_id: 0,
            },
            &[],
        );
    }
}
