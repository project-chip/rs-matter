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

//! The built-in mDNS implementation of `rs-matter`.
//!
//! Can be used on any OS / platform, as long as the platform-specific mDNS implementation
//! (if there is one) is stopped and not running on the mDNS port 5353.

use core::future::Future;
use core::net::IpAddr;
use core::pin::pin;

use domain::base::Message;

use rand_core::Rng;

use crate::crypto::Crypto;
use crate::error::{Error, ErrorCode};
use crate::fabric::MAX_FABRICS;
use crate::network::mdns::{MDNS_IPV4_BROADCAST_ADDR, MDNS_IPV6_BROADCAST_ADDR, MDNS_PORT};
use crate::network::{
    Address, Ipv4Addr, NetworkReceive, NetworkSend, SocketAddr, SocketAddrV4, SocketAddrV6,
};
use crate::utils::futures::{select, select4, select_array, Coalesce, Either};
use crate::utils::init::{init, init_array_from_fn, Init};
use crate::utils::storage::pooled::Buffers;
use crate::utils::storage::{String, Vec};
use crate::utils::sync::IfMutex;
use crate::utils::timers::{Duration, Timer};
use crate::MdnsResponder;
use crate::TransportHost;

use super::{MatterLocalService, MdnsLocalService};

pub use query::{build_browse_query, build_resolve_query, parse_into_answer};
pub use respond::{Host, RespondMode};

use types::NameSlice;

mod query;
mod respond;
mod types;

const MAX_SERVICES: usize = MAX_FABRICS + 1;

/// The TTL of the records announced and answered with.
const TTL_SECS: u32 = 120;

/// Map the `domain` errors which mean that the buffer is too small
fn buffer_too_small<E>(_: E) -> Error {
    ErrorCode::BufferTooSmall.into()
}

/// Map the other `domain` errors
fn mdns_error<E>(_: E) -> Error {
    ErrorCode::MdnsError.into()
}

/// How many times the services are announced, at startup and on a change.
const ANNOUNCEMENTS: u8 = 2;

/// The interval between those announcements.
const ANNOUNCE_INTERVAL_SECS: u64 = 1;

/// A built-in mDNS responder for Matter, utilizing a custom mDNS protocol implementation.
///
/// `no_std` and `no-alloc` and thus suitable for MCUs as well when there is no running mDNS service as part of the OS,
///
/// It answers for one node; [`SharedBuiltinMdns`] answers for several nodes on the same host.
pub struct BuiltinMdns {
    services_cur: Services,
    services_new: Services,
}

impl BuiltinMdns {
    /// Create a new instance of the built-in mDNS responder.
    pub const fn new() -> Self {
        Self {
            services_cur: Vec::new(),
            services_new: Vec::new(),
        }
    }

    /// Return an in-place initializer for the built-in mDNS responder.
    pub fn init() -> impl Init<Self> {
        init!(Self {
            services_cur <- Vec::init(),
            services_new <- Vec::init(),
        })
    }

    /// Run the built-in mDNS responder + querier.
    ///
    /// On a single shared socket, this concurrently:
    /// - broadcasts the local Matter services and answers inbound queries about them,
    /// - services [`Transport::resolve`](crate::Transport::resolve) requests, and
    /// - services [`Transport::browse`](crate::Transport::browse)
    ///   requests,
    ///
    /// firing the corresponding mDNS query and depositing the parsed answers back
    /// for the awaiting caller.
    ///
    /// # Arguments
    /// * `send` - An object implementing the `NetworkSend` trait for sending mDNS packets.
    /// * `recv` - An object implementing the `NetworkReceive` trait for receiving mDNS packets.
    /// * `host` - A reference to the `Host` instance that provides basic mDNS host information.
    /// * `ipv4_interface` - An optional IPv4 address for the interface to use for mDNS broadcasts.
    /// * `ipv6_interface` - An optional IPv6 interface index for the interface to use for mDNS broadcasts.
    /// * `matter` - The Matter instance whose services to publish / whose resolve+browse to service.
    /// * `crypto` - The crypto backend (used for randomized send delays).
    #[allow(clippy::too_many_arguments)]
    pub async fn run<S, R, C>(
        &mut self,
        send: S,
        recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        node: &dyn TransportHost,
        crypto: C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        load_services(node, &mut self.services_cur)?;
        self.services_new.clear();

        // Its waiters are the branches of the `select4` below, so they share one waker.
        let send = IfMutex::new((send, &mut self.services_new));

        let responder = node.transport().mdns_responder();

        let mut broadcast = pin!(Self::broadcast(
            &send,
            &mut self.services_cur,
            host,
            ipv4_interface,
            ipv6_interface,
            node,
            &crypto
        ));
        let mut respond = pin!(Self::respond(
            &send,
            recv,
            host,
            ipv4_interface,
            ipv6_interface,
            node,
            &crypto,
        ));
        let mut resolve = pin!(Self::resolve(
            &send,
            ipv4_interface,
            ipv6_interface,
            &responder,
            node,
            &crypto,
        ));
        let mut browse = pin!(Self::browse(
            &send,
            ipv4_interface,
            ipv6_interface,
            &responder,
            node,
            &crypto,
        ));

        select4(&mut broadcast, &mut respond, &mut resolve, &mut browse)
            .coalesce()
            .await
    }

    /// MdnsLocalService `Transport::resolve` requests: pick up a pending resolve request
    /// and emit the corresponding mDNS query on the shared socket.
    async fn resolve<S, C>(
        send: &IfMutex<(S, &mut Services)>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        responder: &MdnsResponder<'_>,
        node: &dyn TransportHost,
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        loop {
            let service = responder.wait_resolve_request().await;

            // Compose the instance name straight from labels (a tiny buffer for
            // the variable hex label; the rest are static `&str`s) - no full-name
            // buffer + re-parse.
            let mut label = String::<33>::new();
            let name = NameSlice::new(service.query_name_labels(&mut label));

            // A small random delay before sending, as per spec (collision avoidance).
            rand_delay(crypto)?.await;

            let mut send_guard = send.lock().await;
            let send = &mut send_guard.0;

            // Acquire the Matter transport TX buffer only for the duration of
            // this one query, so as not to starve the Matter send loop.
            let tx_buf = node.transport().tx_buffer();
            let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
            let buf = &mut *tx_buf;

            let len = build_resolve_query(&name, buf)?;

            for addr in broadcast_addrs(ipv4_interface, ipv6_interface) {
                if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
                    warn!("Failed to send mDNS query to {}: {}", addr, e);
                } else {
                    debug!("Sent mDNS resolve query {} to {}", name, addr);
                }
            }
        }
    }

    /// Serve browse requests: pick up a pending one and emit the corresponding
    /// mDNS query on the shared socket, narrowed to the most selective subtype
    /// (see [`MdnsBrowseQuery::service_type`](super::MdnsBrowseQuery::service_type));
    /// the responder then deposits the answers.
    async fn browse<S, C>(
        send: &IfMutex<(S, &mut Services)>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        responder: &MdnsResponder<'_>,
        node: &dyn TransportHost,
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        loop {
            let query = responder.wait_browse_request().await;

            // A small random delay before sending, as per spec (collision avoidance).
            rand_delay(crypto)?.await;

            let mut send_guard = send.lock().await;
            let send = &mut send_guard.0;

            let tx_buf = node.transport().tx_buffer();
            let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
            let buf = &mut *tx_buf;

            // Compose the browse name straight from labels: the most-selective
            // subtype (a tiny buffer) under `_sub.<service>.local`, or the bare
            // service type for an unfiltered browse - no full-name buffer.
            let [service, protocol] = query.base_service_labels();
            let mut sbuf = String::<24>::new();
            let len = if let Some(sub) = query.subtype(&mut sbuf) {
                build_browse_query(
                    NameSlice::new([sub, "_sub", service, protocol, "local"]),
                    buf,
                )?
            } else {
                build_browse_query(NameSlice::new([service, protocol, "local"]), buf)?
            };

            for addr in broadcast_addrs(ipv4_interface, ipv6_interface) {
                if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
                    warn!("Failed to send mDNS browse query to {}: {}", addr, e);
                } else {
                    debug!("Sent mDNS browse query to {}", addr);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn broadcast<S, C>(
        send: &IfMutex<(S, &mut Services)>,
        services_cur: &mut Services,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        node: &dyn TransportHost,
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        // The services are announced at startup and whenever they change -
        // twice, a second apart (RFC 6762 section 8.3) - and not otherwise:
        // queriers refresh their caches by themselves, and a device that sleeps
        // is not woken up to re-announce.
        let mut announcements = ANNOUNCEMENTS;

        loop {
            {
                let mut send_guard = send.lock().await;

                let send_guard = &mut *send_guard;
                let (send, services_new) = (&mut send_guard.0, &mut *send_guard.1);

                load_services(node, services_new)?;

                for service in &*services_cur {
                    if !services_new.iter().any(|s| s == service) {
                        trace!(
                            "MdnsLocalService {:?} is no longer live and will be retired",
                            service
                        );

                        broadcast_one(
                            &mut *send,
                            host,
                            service,
                            true,
                            ipv4_interface,
                            ipv6_interface,
                            node,
                            crypto,
                        )
                        .await?;
                    }
                }

                for service in &*services_new {
                    trace!("Announcing service {:?}", service);

                    broadcast_one(
                        &mut *send,
                        host,
                        service,
                        false,
                        ipv4_interface,
                        ipv6_interface,
                        node,
                        crypto,
                    )
                    .await?;
                }

                services_cur.clear();
                services_cur
                    .extend_from_slice(services_new)
                    .map_err(|_| Error::from(ErrorCode::ResourceExhausted))?;
            }

            announcements -= 1;

            if announcements > 0 {
                let changed = node.transport().wait_mdns();
                let next = Timer::after(Duration::from_secs(ANNOUNCE_INTERVAL_SECS));

                if let Either::First(()) = select(changed, next).await {
                    announcements = ANNOUNCEMENTS;
                }
            } else {
                node.transport().wait_mdns().await;
                announcements = ANNOUNCEMENTS;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn respond<S, R, C>(
        send: &IfMutex<(S, &mut Services)>,
        mut recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        node: &dyn TransportHost,
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        loop {
            recv.wait_available().await?;

            {
                // NOTE: We only hold the Matter transport RX buffer for the
                // duration of the `recv_from` + `services_new` snapshot +
                // per-service response dispatch — the TX buffer is taken
                // per-send by `respond_one` so the Matter IM responder can
                // interleave with us. See the matching change in
                // `broadcast_one` for why this matters (TC_IDM_1_2 flake).
                let rx_buf = node.transport().rx_buffer();
                let mut rx_buf = rx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
                let rx_buf = &mut *rx_buf;

                let (len, addr) = recv.recv_from(rx_buf).await?;
                let packet = &rx_buf[..len];

                if deposit(packet, host, ipv6_interface, &[node]) {
                    continue;
                }

                let mut send_guard = send.lock().await;

                let send_guard = &mut *send_guard;
                let (send, services_new) = (&mut send_guard.0, &mut *send_guard.1);

                load_services(node, services_new)?;

                for service in &*services_new {
                    trace!(
                        "Considering mDNS query for service {:?} from {}",
                        service,
                        addr
                    );

                    respond_one(
                        &mut *send,
                        addr,
                        packet,
                        host,
                        service,
                        ipv4_interface,
                        ipv6_interface,
                        node,
                        crypto,
                    )
                    .await?;
                }
            }
        }
    }
}

impl Default for BuiltinMdns {
    fn default() -> Self {
        Self::new()
    }
}

/// A built-in mDNS responder for `N` Matter nodes on the same host, such as
/// several bridges of one device.
///
/// The same as [`BuiltinMdns`], for all nodes, under the same host name and
/// addresses, on one socket. The nodes listen on different ports.
pub struct SharedBuiltinMdns<const N: usize> {
    services_cur: [Services; N],
    services_new: [Services; N],
}

impl<const N: usize> SharedBuiltinMdns<N> {
    /// Create a new instance of the shared built-in mDNS responder.
    pub const fn new() -> Self {
        Self {
            services_cur: [const { Vec::new() }; N],
            services_new: [const { Vec::new() }; N],
        }
    }

    /// Return an in-place initializer for the shared built-in mDNS responder.
    pub fn init() -> impl Init<Self> {
        init!(Self {
            services_cur <- init_array_from_fn(|_| Vec::init()),
            services_new <- init_array_from_fn(|_| Vec::init()),
        })
    }

    /// Run the built-in mDNS responder + querier for all `nodes`.
    ///
    /// The same as [`BuiltinMdns::run`], for each of the nodes. The mDNS
    /// packets are received into the RX buffer of the first node, and each
    /// node's own TX buffer sends what is about it.
    #[allow(clippy::too_many_arguments)]
    pub async fn run<S, R, C>(
        &mut self,
        send: S,
        recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        nodes: [&dyn TransportHost; N],
        crypto: C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        const { core::assert!(N > 0, "No nodes") };

        for (node, services) in nodes.iter().zip(&mut self.services_cur) {
            load_services(*node, services)?;
        }

        for services in &mut self.services_new {
            services.clear();
        }

        // Its waiters are the branches of the `select4` below, so they share one waker.
        let send = IfMutex::new((send, &mut self.services_new));

        let responders: [_; N] =
            core::array::from_fn(|index| nodes[index].transport().mdns_responder());

        let mut broadcast = pin!(Self::broadcast(
            &send,
            &mut self.services_cur,
            host,
            ipv4_interface,
            ipv6_interface,
            &nodes,
            &crypto
        ));
        let mut respond = pin!(Self::respond(
            &send,
            recv,
            host,
            ipv4_interface,
            ipv6_interface,
            &nodes,
            &crypto,
        ));
        let mut resolve = pin!(Self::resolve(
            &send,
            ipv4_interface,
            ipv6_interface,
            &responders,
            &nodes,
            &crypto,
        ));
        let mut browse = pin!(Self::browse(
            &send,
            ipv4_interface,
            ipv6_interface,
            &responders,
            &nodes,
            &crypto,
        ));

        select4(&mut broadcast, &mut respond, &mut resolve, &mut browse)
            .coalesce()
            .await
    }

    /// MdnsLocalService `Transport::resolve` requests: pick up a pending resolve request
    /// and emit the corresponding mDNS query on the shared socket.
    async fn resolve<S, C>(
        send: &IfMutex<(S, &mut [Services; N])>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        responders: &[MdnsResponder<'_>; N],
        nodes: &[&dyn TransportHost; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        loop {
            let (service, index) = select_array(core::array::from_fn::<_, N, _>(|index| {
                responders[index].wait_resolve_request()
            }))
            .await;

            // Compose the instance name straight from labels (a tiny buffer for
            // the variable hex label; the rest are static `&str`s) - no full-name
            // buffer + re-parse.
            let mut label = String::<33>::new();
            let name = NameSlice::new(service.query_name_labels(&mut label));

            // A small random delay before sending, as per spec (collision avoidance).
            rand_delay(crypto)?.await;

            let mut send_guard = send.lock().await;
            let send = &mut send_guard.0;

            // Acquire the Matter transport TX buffer only for the duration of
            // this one query, so as not to starve the Matter send loop.
            let tx_buf = nodes[index].transport().tx_buffer();
            let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
            let buf = &mut *tx_buf;

            let len = build_resolve_query(&name, buf)?;

            for addr in broadcast_addrs(ipv4_interface, ipv6_interface) {
                if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
                    warn!("Failed to send mDNS query to {}: {}", addr, e);
                } else {
                    debug!("Sent mDNS resolve query {} to {}", name, addr);
                }
            }
        }
    }

    /// Serve browse requests: pick up a pending one and emit the corresponding
    /// mDNS query on the shared socket, narrowed to the most selective subtype
    /// (see [`MdnsBrowseQuery::service_type`](super::MdnsBrowseQuery::service_type));
    /// the responder then deposits the answers.
    async fn browse<S, C>(
        send: &IfMutex<(S, &mut [Services; N])>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        responders: &[MdnsResponder<'_>; N],
        nodes: &[&dyn TransportHost; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        loop {
            let (query, index) = select_array(core::array::from_fn::<_, N, _>(|index| {
                responders[index].wait_browse_request()
            }))
            .await;

            // A small random delay before sending, as per spec (collision avoidance).
            rand_delay(crypto)?.await;

            let mut send_guard = send.lock().await;
            let send = &mut send_guard.0;

            let tx_buf = nodes[index].transport().tx_buffer();
            let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
            let buf = &mut *tx_buf;

            // Compose the browse name straight from labels: the most-selective
            // subtype (a tiny buffer) under `_sub.<service>.local`, or the bare
            // service type for an unfiltered browse - no full-name buffer.
            let [service, protocol] = query.base_service_labels();
            let mut sbuf = String::<24>::new();
            let len = if let Some(sub) = query.subtype(&mut sbuf) {
                build_browse_query(
                    NameSlice::new([sub, "_sub", service, protocol, "local"]),
                    buf,
                )?
            } else {
                build_browse_query(NameSlice::new([service, protocol, "local"]), buf)?
            };

            for addr in broadcast_addrs(ipv4_interface, ipv6_interface) {
                if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
                    warn!("Failed to send mDNS browse query to {}: {}", addr, e);
                } else {
                    debug!("Sent mDNS browse query to {}", addr);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn broadcast<S, C>(
        send: &IfMutex<(S, &mut [Services; N])>,
        services_cur: &mut [Services; N],
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        nodes: &[&dyn TransportHost; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        // The services are announced at startup and whenever they change -
        // twice, a second apart (RFC 6762 section 8.3) - and not otherwise:
        // queriers refresh their caches by themselves, and a device that sleeps
        // is not woken up to re-announce.
        let mut announcements = ANNOUNCEMENTS;

        loop {
            {
                let mut send_guard = send.lock().await;

                let send_guard = &mut *send_guard;
                let (send, services_new) = (&mut send_guard.0, &mut *send_guard.1);

                // An index, as zipped iterators would take more room in the
                // future across the awaits below
                for index in 0..N {
                    let node = nodes[index];
                    let services_cur = &mut services_cur[index];
                    let services_new = &mut services_new[index];

                    load_services(node, services_new)?;

                    for service in &*services_cur {
                        if !services_new.iter().any(|s| s == service) {
                            trace!(
                                "MdnsLocalService {:?} is no longer live and will be retired",
                                service
                            );

                            broadcast_one(
                                &mut *send,
                                host,
                                service,
                                true,
                                ipv4_interface,
                                ipv6_interface,
                                node,
                                crypto,
                            )
                            .await?;
                        }
                    }

                    for service in &*services_new {
                        trace!("Announcing service {:?}", service);

                        broadcast_one(
                            &mut *send,
                            host,
                            service,
                            false,
                            ipv4_interface,
                            ipv6_interface,
                            node,
                            crypto,
                        )
                        .await?;
                    }

                    services_cur.clear();
                    services_cur
                        .extend_from_slice(services_new)
                        .map_err(|_| Error::from(ErrorCode::ResourceExhausted))?;
                }
            }

            announcements -= 1;

            if announcements > 0 {
                let changed = Self::wait_changed(nodes);
                let next = Timer::after(Duration::from_secs(ANNOUNCE_INTERVAL_SECS));

                if let Either::First(_) = select(changed, next).await {
                    announcements = ANNOUNCEMENTS;
                }
            } else {
                Self::wait_changed(nodes).await;
                announcements = ANNOUNCEMENTS;
            }
        }
    }

    /// Wait until the services of any of the nodes might have changed
    fn wait_changed<'a>(
        nodes: &[&'a dyn TransportHost; N],
    ) -> impl Future<Output = ((), usize)> + 'a {
        select_array(core::array::from_fn::<_, N, _>(|index| {
            nodes[index].transport().wait_mdns()
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn respond<S, R, C>(
        send: &IfMutex<(S, &mut [Services; N])>,
        mut recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        nodes: &[&dyn TransportHost; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        loop {
            recv.wait_available().await?;

            {
                // NOTE: We only hold the Matter transport RX buffer for the
                // duration of the `recv_from` + `services_new` snapshot +
                // per-service response dispatch — the TX buffer is taken
                // per-send by `respond_one` so the Matter IM responder can
                // interleave with us. See the matching change in
                // `broadcast_one` for why this matters (TC_IDM_1_2 flake).
                let rx_buf = nodes[0].transport().rx_buffer();
                let mut rx_buf = rx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
                let rx_buf = &mut *rx_buf;

                let (len, addr) = recv.recv_from(rx_buf).await?;
                let packet = &rx_buf[..len];

                if deposit(packet, host, ipv6_interface, nodes) {
                    continue;
                }

                let mut send_guard = send.lock().await;

                let send_guard = &mut *send_guard;
                let (send, services_new) = (&mut send_guard.0, &mut *send_guard.1);

                // An index, as zipped iterators would take more room in the
                // future across the awaits below
                for index in 0..N {
                    let node = nodes[index];
                    let services_new = &mut services_new[index];

                    load_services(node, services_new)?;

                    for service in &*services_new {
                        trace!(
                            "Considering mDNS query for service {:?} from {}",
                            service,
                            addr
                        );

                        respond_one(
                            &mut *send,
                            addr,
                            packet,
                            host,
                            service,
                            ipv4_interface,
                            ipv6_interface,
                            node,
                            crypto,
                        )
                        .await?;
                    }
                }
            }
        }
    }
}

impl<const N: usize> Default for SharedBuiltinMdns<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// The live services of one node
type Services = Vec<MatterLocalService, MAX_SERVICES>;

/// Replace `services` with the live services of `node`
fn load_services(node: &dyn TransportHost, services: &mut Services) -> Result<(), Error> {
    services.clear();

    node.mdns_services(&mut |s| {
        services
            .push(s)
            .map_err(|_| Error::from(ErrorCode::ResourceExhausted))
    })
}

#[allow(clippy::too_many_arguments)]
async fn broadcast_one<S, C>(
    send: &mut S,
    host: &Host<'_>,
    service: &MatterLocalService,
    service_remove: bool,
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
    node: &dyn TransportHost,
    crypto: &C,
) -> Result<(), Error>
where
    S: NetworkSend,
    C: Crypto,
{
    let ttl = if service_remove { 0 } else { TTL_SECS };

    for addr in Iterator::chain(
        ipv4_interface
            .map(|_| SocketAddr::V4(SocketAddrV4::new(MDNS_IPV4_BROADCAST_ADDR, MDNS_PORT)))
            .into_iter(),
        ipv6_interface.map(|interface| {
            SocketAddr::V6(SocketAddrV6::new(
                MDNS_IPV6_BROADCAST_ADDR,
                MDNS_PORT,
                0,
                interface,
            ))
        }),
    ) {
        rand_delay(crypto)?.await;

        // Acquire the Matter transport TX buffer *per send-target*
        // rather than across the whole broadcast iteration. Holding
        // it across the iteration would starve the Matter IM
        // responder of TX, especially during the post-`OpenCommissioningWindow`
        // announce burst.
        let tx_buf = node.transport().tx_buffer();
        let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
        let buf = &mut *tx_buf;

        let (service_dns, buf) = service.service(node, buf)?;
        let len = host.broadcast(&service_dns, buf, TTL_SECS, ttl)?;
        if len == 0 {
            continue;
        }

        if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
            warn!("Failed to send mDNS broadcast to {}: {}", addr, e);
        } else {
            debug!("Broadcasting mDNS entry to {}", addr);
        }
    }

    Ok(())
}

/// Deposit `packet` into the in-flight resolve and browse requests of `nodes`
/// if it is a response, and return whether it is.
///
/// Responses (QR=1) are answers to our own browse/resolve queries; queries
/// (QR=0) are questions about our services to be responded to.
fn deposit(
    packet: &[u8],
    host: &Host<'_>,
    ipv6_interface: Option<u32>,
    nodes: &[&dyn TransportHost],
) -> bool {
    let is_response = matches!(
        Message::from_octets(packet).map(|m| m.header().flags().qr),
        Ok(true)
    );

    if is_response {
        match parse_into_answer(packet, ipv6_interface) {
            Ok(Some(answer)) => {
                for node in nodes {
                    node.transport()
                        .try_deposit_mdns_resolve(&answer, host.ipv6);
                    node.transport().try_deposit_mdns_browse(&answer);
                }
            }
            Ok(None) => {}
            Err(e) => debug!("Failed to parse mDNS response: {:?}", e),
        }
    }

    is_response
}

#[allow(clippy::too_many_arguments)]
async fn respond_one<S, C>(
    send: &mut S,
    addr: Address,
    query: &[u8],
    host: &Host<'_>,
    service: &MatterLocalService,
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
    node: &dyn TransportHost,
    crypto: &C,
) -> Result<(), Error>
where
    S: NetworkSend,
    C: Crypto,
{
    // Acquire the Matter transport TX buffer only for the
    // duration of this one response so as not to starve the Matter
    // send loop.
    let tx_buf = node.transport().tx_buffer();
    let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
    let buf = &mut *tx_buf;

    let (service, buf) = service.service(node, buf)?;

    // RFC 6762 §6.7: a query whose UDP source port is not 5353 comes from
    // a legacy unicast resolver and gets a unicast reply with the legacy
    // semantics (echoed question section, original query ID, capped TTL,
    // no cache-flush bit).
    let src_addr = unwrap!(addr.udp());
    let legacy_unicast = src_addr.port() != MDNS_PORT;

    let (len, mode) = match host.respond(&service, query, buf, TTL_SECS, legacy_unicast) {
        Ok(r) => r,
        Err(err) => {
            warn!("mDNS protocol error {} while replying to {}", err, addr);
            return Ok(());
        }
    };

    if len == 0 || matches!(mode, RespondMode::Skip) {
        return Ok(());
    }

    let reply_addr = match mode {
        RespondMode::Skip => return Ok(()),
        RespondMode::Unicast => Some(src_addr),
        RespondMode::Multicast { delay } => {
            if delay {
                rand_delay(crypto)?.await;
            }

            let ipv4 = matches!(src_addr.ip().to_canonical(), IpAddr::V4(_));
            if ipv4 {
                ipv4_interface
                    .map(|_| SocketAddr::V4(SocketAddrV4::new(MDNS_IPV4_BROADCAST_ADDR, MDNS_PORT)))
            } else {
                ipv6_interface.map(|interface| {
                    SocketAddr::V6(SocketAddrV6::new(
                        MDNS_IPV6_BROADCAST_ADDR,
                        MDNS_PORT,
                        0,
                        interface,
                    ))
                })
            }
        }
    };

    if let Some(reply_addr) = reply_addr {
        debug!("Replying to mDNS query from {} on {}", addr, reply_addr);

        if let Err(e) = send.send_to(&buf[..len], Address::Udp(reply_addr)).await {
            warn!("Failed to send mDNS response to {}: {}", reply_addr, e);
        }
    } else {
        debug!(
            "Cannot reply to mDNS query from {}: no suitable broadcast address found",
            addr
        );
    }

    Ok(())
}

/// The mDNS multicast send targets for the configured interfaces.
fn broadcast_addrs(
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
) -> impl Iterator<Item = SocketAddr> {
    Iterator::chain(
        ipv4_interface
            .map(|_| SocketAddr::V4(SocketAddrV4::new(MDNS_IPV4_BROADCAST_ADDR, MDNS_PORT)))
            .into_iter(),
        ipv6_interface.map(|interface| {
            SocketAddr::V6(SocketAddrV6::new(
                MDNS_IPV6_BROADCAST_ADDR,
                MDNS_PORT,
                0,
                interface,
            ))
        }),
    )
}

fn rand_delay<C: Crypto>(crypto: &C) -> Result<Timer, Error> {
    let mut b = [0];

    let mut rand = crypto.weak_rand()?;

    rand.fill_bytes(&mut b);

    // Generate a delay between 20 and 120 ms, as per spec
    let delay_ms = 20 + (b[0] as u32 * 100 / 256);

    Ok(Timer::after(Duration::from_millis(delay_ms as _)))
}

#[cfg(all(test, feature = "std"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    extern crate std;

    use core::pin::pin;

    use std::collections::VecDeque;
    use std::vec::Vec;

    use crate::basic_info::BasicInfoConfig;
    use crate::crypto::test_only_crypto;
    use crate::error::Error;
    use crate::fabric::Fabrics;
    use crate::network::mdns::MDNS_PORT;
    use crate::network::{
        Address, Ipv4Addr, MatterLocalService, NetworkReceive, NetworkSend, SocketAddr,
        SocketAddrV4,
    };
    use crate::session::Sessions;
    use crate::utils::futures::{block_on, select, Either};
    use crate::utils::sync::blocking::Mutex;
    use crate::utils::sync::Notification;
    use crate::utils::timers::{with_timeout, Duration};
    use crate::{Transport, TransportHost};

    use super::{parse_into_answer, Host, SharedBuiltinMdns};

    const HOST_IPV4: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 10);

    /// A node open for commissioning, on its own port
    struct TestNode {
        transport: Transport,
        dev_det: BasicInfoConfig<'static>,
        id: u64,
        port: u16,
        #[cfg(feature = "groups")]
        groupcast_testing: crate::groupcast::TestingBridge,
    }

    impl TestNode {
        fn new(id: u64, port: u16) -> Self {
            Self {
                transport: Transport::new(None),
                dev_det: BasicInfoConfig::new(),
                id,
                port,
                #[cfg(feature = "groups")]
                groupcast_testing: crate::groupcast::TestingBridge::new(),
            }
        }
    }

    impl TransportHost for TestNode {
        fn transport(&self) -> &Transport {
            &self.transport
        }

        fn with_fabrics(&self, f: &mut dyn FnMut(&mut Sessions, &Fabrics)) {
            let fabrics = Fabrics::new();
            self.transport.with_sessions(|s| f(s, &fabrics));
        }

        fn mdns_services(
            &self,
            f: &mut dyn FnMut(MatterLocalService) -> Result<(), Error>,
        ) -> Result<(), Error> {
            f(MatterLocalService::Commissionable {
                id: self.id,
                discriminator: 3840,
                enhanced: false,
            })
        }

        fn dev_det(&self) -> &BasicInfoConfig<'static> {
            &self.dev_det
        }

        fn port(&self) -> u16 {
            self.port
        }

        fn icd_advertisement(&self) -> Option<crate::icd::IcdAdvertisement> {
            None
        }

        #[cfg(feature = "groups")]
        fn groupcast_testing(&self) -> &crate::groupcast::TestingBridge {
            &self.groupcast_testing
        }
    }

    /// The socket of the responder, on a network where everything it multicasts
    /// comes back to it
    struct Loopback {
        queue: Mutex<VecDeque<Vec<u8>>>,
        sent: Mutex<Vec<Vec<u8>>>,
        available: Notification,
    }

    impl NetworkSend for &Loopback {
        async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), Error> {
            self.sent.lock(|sent| sent.push(data.to_vec()));
            self.queue.lock(|queue| queue.push_back(data.to_vec()));
            self.available.notify();

            Ok(())
        }
    }

    impl NetworkReceive for &Loopback {
        async fn wait_available(&mut self) -> Result<(), Error> {
            while self.queue.lock(|queue| queue.is_empty()) {
                self.available.wait().await;
            }

            Ok(())
        }

        async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
            self.wait_available().await?;

            let packet = self.queue.lock(|queue| queue.pop_front()).unwrap();
            buffer[..packet.len()].copy_from_slice(&packet);

            let from = SocketAddr::V4(SocketAddrV4::new(HOST_IPV4, MDNS_PORT));

            Ok((packet.len(), Address::Udp(from)))
        }
    }

    /// One responder for two nodes announces both, each with its own port, and
    /// serves each node's resolve of the other.
    #[test]
    fn one_responder_serves_two_nodes() {
        let nodes = [TestNode::new(1, 5540), TestNode::new(2, 5541)];
        let net = Loopback {
            queue: Mutex::new(VecDeque::new()),
            sent: Mutex::new(Vec::new()),
            available: Notification::new(),
        };
        let mut mdns = SharedBuiltinMdns::<2>::new();

        let host = Host {
            hostname: "TESTHOST",
            ip: HOST_IPV4,
            ipv6: &[],
        };

        block_on(async {
            let run = pin!(mdns.run(
                &net,
                &net,
                &host,
                Some(HOST_IPV4),
                None,
                [&nodes[0], &nodes[1]],
                test_only_crypto(),
            ));

            let test = pin!(async {
                for (from, to) in [(1, 0), (0, 1)] {
                    let resolve = nodes[from]
                        .transport()
                        .resolve_commissionable_addrs(nodes[to].id);
                    let addrs = with_timeout(Duration::from_secs(5), resolve)
                        .await
                        .expect("The resolve timed out")
                        .expect("The resolve failed");

                    assert!(
                        addrs
                            .iter()
                            .any(|addr| addr.udp().map(|addr| addr.port()) == Some(nodes[to].port)),
                        "Node {from} resolved node {to} as {addrs:?}"
                    );
                }
            });

            match select(run, test).await {
                Either::First(result) => panic!("The responder quit: {result:?}"),
                Either::Second(()) => (),
            }
        });

        let ports = net.sent.lock(|sent| {
            sent.iter()
                .filter_map(|packet| parse_into_answer(packet, None).ok().flatten())
                .filter_map(|answer| answer.port)
                .collect::<Vec<_>>()
        });

        assert!(ports.contains(&5540) && ports.contains(&5541), "{ports:?}");
    }
}
