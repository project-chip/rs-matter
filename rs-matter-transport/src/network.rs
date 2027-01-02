/*
 *
 *    Copyright (c) 2022-2027 Project CHIP Authors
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

use core::fmt::{self, Debug, Display};
use core::future::Future;
use core::pin::pin;

pub use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::fabric::Fabric;
use crate::utils::futures::{select, Either};
use crate::utils::sync::MaybeSend;

pub use error::{NetworkError, NetworkErrorCode};

pub mod btp;
mod error;
pub mod mdns;
pub mod paftp;
pub mod tcp;
pub mod udp;

// Maximum UDP RX packet size per Matter spec
pub const MAX_RX_PACKET_SIZE: usize = 1583;

// Maximum UDP TX packet size per Matter spec
pub const MAX_TX_PACKET_SIZE: usize = 1280 - 40/*IPV6 header size*/ - 8/*UDP header size*/;

// Maximum TCP RX packet size derived from the configured buffer size (`IM_BUFFER_SIZE`).
pub const MAX_RX_LARGE_PACKET_SIZE: usize = crate::dm::IM_BUFFER_SIZE;

// Maximum TCP TX packet size derived from the configured buffer size (`IM_BUFFER_SIZE`).
pub const MAX_TX_LARGE_PACKET_SIZE: usize = MAX_RX_LARGE_PACKET_SIZE;

/// A Matter service that **this** node advertises (publishes) over a discovery
/// transport such as mDNS.
///
/// This is the *publish-side* identity; the *query-side* analog is
/// [`MatterRemoteService`]. The discovery-transport encoding (e.g. the mDNS
/// `MdnsLocalService` record) lives in the [`mdns`] module
/// ([`MatterLocalService::service`]).
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MatterLocalService {
    /// A commissioned Matter service for a particular fabric
    ///
    /// The published name is in the form `<compressed-fabric-id-hex>-<node-id-hex>`.
    Commissioned {
        compressed_fabric_id: u64,
        node_id: u64,
    },
    /// A non-commissioned Matter service
    ///
    /// The published name is in the form `<id-hex>`. The discriminator should be used as an mDNS TXT entry
    Commissionable {
        id: u64,
        /// The discriminator to be communicated over mDNS
        discriminator: u16,
        /// Whether this is an enhanced (ECM) commissioning window (`CM=2`) vs basic (`CM=1`)
        enhanced: bool,
    },
}

impl MatterLocalService {
    /// The service of the provided fabric, if the fabric is commissioned.
    pub fn for_fabric(fabric: &Fabric) -> Option<Self> {
        (!fabric.noc().is_empty()).then_some(Self::Commissioned {
            compressed_fabric_id: fabric.compressed_fabric_id(),
            node_id: fabric.node_id(),
        })
    }
}

/// A Matter service **elsewhere** that this node resolves / looks up over a
/// discovery transport such as mDNS.
///
/// This is the *query-side* analog of the *publish-side* [`MatterLocalService`]:
/// it identifies a single Matter service instance to resolve (SRV/TXT/A/AAAA),
/// rather than describing one to advertise. The discovery-transport encoding
/// (e.g. the mDNS instance name) lives in the [`mdns`] module
/// (`MatterRemoteService::instance_name`).
///
/// Note that *browsing* (enumerating all commissionable or operational nodes)
/// does not need a `MatterRemoteService` - it is a PTR query against the bare
/// service type.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MatterRemoteService {
    /// A specific operational (commissioned) node.
    ///
    /// The instance name is `<compressed-fabric-id-hex>-<node-id-hex>._matter._tcp.local`.
    Operational {
        compressed_fabric_id: u64,
        node_id: u64,
    },
    /// A specific commissionable instance.
    ///
    /// The instance name is `<id-hex>._matterc._udp.local`.
    Commissionable { id: u64 },
}

/// A Bluetooth address.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BtAddr(pub [u8; 6]);

impl Display for BtAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for BtAddr {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0],
            self.0[1],
            self.0[2],
            self.0[3],
            self.0[4],
            self.0[5]
        )
    }
}

/// The address of a peer reached over Wi-Fi Public Action Frames (PAF).
///
/// The same device has another address for each attempt to reach it, as the IDs differ.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PafAddr {
    /// The MAC address of the peer
    pub mac: [u8; 6],
    /// The ID of our own publish or subscribe instance
    pub id: u32,
    /// The ID of the subscribe or publish instance of the peer
    pub peer_id: u32,
}

impl PafAddr {
    /// An unspecified address.
    pub const fn new() -> Self {
        Self {
            mac: [0; 6],
            id: 0,
            peer_id: 0,
        }
    }
}

impl Default for PafAddr {
    fn default() -> Self {
        Self::new()
    }
}

impl Display for PafAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X} ({}/{})",
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            self.mac[4],
            self.mac[5],
            self.id,
            self.peer_id
        )
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for PafAddr {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X} ({}/{})",
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            self.mac[4],
            self.mac[5],
            self.id,
            self.peer_id
        )
    }
}

/// An enum representing a network address for all supported protocols by the Matter specification (UDP, TCP, BTP and PAFTP).
#[derive(Eq, PartialEq, Copy, Clone)]
pub enum Address {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Btp(BtAddr),
    Paf(PafAddr),
}

impl Address {
    pub const fn new() -> Self {
        Self::Udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    pub const fn is_reliable(&self) -> bool {
        matches!(self, Self::Tcp(_) | Self::Btp(_) | Self::Paf(_))
    }

    pub const fn is_udp(&self) -> bool {
        matches!(self, Self::Udp(_))
    }

    pub const fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    pub const fn is_btp(&self) -> bool {
        matches!(self, Self::Btp(_))
    }

    pub const fn is_paf(&self) -> bool {
        matches!(self, Self::Paf(_))
    }

    /// Return this address with its IP canonicalized: an IPv4-mapped IPv6
    /// address (`::ffff:a.b.c.d`) is rewritten to its true IPv4 form, leaving
    /// genuine IPv4 / IPv6 / BTP / PAF addresses unchanged.
    ///
    /// This matters because a dual-stack IPv6 socket reports an IPv4 peer's
    /// packets to `recv_from` in IPv4-mapped form, whereas the same peer is
    /// usually *sent to* (and stored on the session) as a plain `V4` address.
    /// `Address` derives `PartialEq`/`Eq` over the `SocketAddr` (family
    /// included), so without canonicalization `V4(x)` and `V6(::ffff:x)` would
    /// compare unequal and session lookup by peer address would fail (PASE then
    /// reports "PAKE session not found").
    ///
    /// This is used only when *comparing* a session's peer address against a
    /// received one (see `Session::is_for_rx`); the address
    /// stored on the session is left untouched so it still routes replies to the
    /// exact address the peer was reached at.
    pub fn canonical(self) -> Self {
        match self {
            Self::Udp(addr) => Self::Udp(canonical_sockaddr(addr)),
            Self::Tcp(addr) => Self::Tcp(canonical_sockaddr(addr)),
            other => other,
        }
    }

    pub const fn udp(self) -> Option<SocketAddr> {
        match self {
            Self::Udp(addr) => Some(addr),
            _ => None,
        }
    }

    pub const fn tcp(self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(addr) => Some(addr),
            _ => None,
        }
    }

    pub const fn btp(self) -> Option<BtAddr> {
        match self {
            Self::Btp(addr) => Some(addr),
            _ => None,
        }
    }

    pub const fn paf(self) -> Option<PafAddr> {
        match self {
            Self::Paf(addr) => Some(addr),
            _ => None,
        }
    }
}

/// Canonicalize a [`SocketAddr`]: an IPv4-mapped IPv6 address
/// (`::ffff:a.b.c.d`) is rewritten to its true IPv4 form (preserving port),
/// everything else is returned unchanged. See [`Address::canonical`].
fn canonical_sockaddr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_canonical() {
            // `IpAddr::to_canonical` (stable since Rust 1.75) maps
            // `::ffff:a.b.c.d` to `a.b.c.d` and leaves true IPv6 untouched.
            IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            IpAddr::V6(_) => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

impl Default for Address {
    fn default() -> Self {
        Self::new()
    }
}

impl Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Udp(addr) => write!(f, "UDP {}", addr),
            Address::Tcp(addr) => write!(f, "TCP {}", addr),
            Address::Btp(addr) => write!(f, "BTP {}", addr),
            Address::Paf(addr) => write!(f, "PAF {}", addr),
        }
    }
}

impl Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Udp(addr) => writeln!(f, "{}", addr),
            Address::Tcp(addr) => writeln!(f, "{}", addr),
            Address::Btp(addr) => writeln!(f, "{:?}", addr),
            Address::Paf(addr) => writeln!(f, "{:?}", addr),
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for Address {
    fn format(&self, f: defmt::Formatter<'_>) {
        match self {
            Address::Udp(addr) => defmt::write!(f, "UDP {}", addr),
            Address::Tcp(addr) => defmt::write!(f, "TCP {}", addr),
            Address::Btp(addr) => defmt::write!(f, "BTP {}", addr),
            Address::Paf(addr) => defmt::write!(f, "PAF {}", addr),
        }
    }
}

/// A trait for sending data to a network address.
///
/// All network communication in the Matter transport is packetized (including via TCP and Bluetooth), hence
/// this trait models the sending of a single Matter packet of data to a network address.
///
/// Data packetization is expected to be handled by the implementation of this trait, and is trivial
/// for e.g. the UDP transport which is packetized by default, but more complex for e.g. the TCP transport and especially for BTP.
pub trait NetworkSend: MaybeSend {
    /// Send a Matter packet represented as a sequence of bytes (`data`) to the specified address.
    ///
    /// An error means that this one packet was not sent, e.g. because the address is of a
    /// kind the network does not serve, or the peer's network is not reachable. The
    /// transport logs it and goes on.
    fn send_to(
        &mut self,
        data: &[u8],
        addr: Address,
    ) -> impl Future<Output = Result<(), NetworkError>> + MaybeSend;
}

impl<T> NetworkSend for &mut T
where
    T: NetworkSend,
{
    fn send_to(
        &mut self,
        data: &[u8],
        addr: Address,
    ) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).send_to(data, addr)
    }
}

/// A trait for receiving data from a network address.
///
/// All network communication in the Matter transport is packetized (including via TCP and Bluetooth), hence
/// this trait models the receiving of a single Matter packet of data from a network address.
///
/// Data packetization is expected to be handled by the implementation of this trait, and is trivial
/// for e.g. the UDP transport which is packetized by default, but more complex for e.g. the TCP transport and especially for BTP.
pub trait NetworkReceive: MaybeSend {
    /// Wait until a data packet is available to be received.
    ///
    /// Allows the Matter transport layer to re-use a single RX buffer across all network protocol implementations.
    ///
    /// Must be cancel-safe: dropping the future before it completes loses no packet.
    /// [`ChainedNetwork`] drops it as often as [`recv_from`](Self::recv_from).
    ///
    /// An error means that the network cannot receive anymore: it ends the transport.
    fn wait_available(&mut self) -> impl Future<Output = Result<(), NetworkError>> + MaybeSend;

    /// Receive a single data packet from the network.
    ///
    /// Must be cancel-safe: dropping the future before it completes loses no packet.
    /// [`ChainedNetwork`] drops it when its other network has a packet first.
    ///
    /// An error means that the network cannot receive anymore: it ends the transport.
    fn recv_from(
        &mut self,
        buffer: &mut [u8],
    ) -> impl Future<Output = Result<(usize, Address), NetworkError>> + MaybeSend;

    /// Wait until either an incoming packet is available (`Ok(None)`) or a
    /// connection-oriented peer has closed (`Ok(Some(addr))`).
    ///
    /// Transports without connection-close notifications (such as UDP or BTP)
    /// may keep the default implementation, which delegates to [`Self::wait_available`]
    /// and returns `Ok(None)`.
    ///
    /// Must be cancel-safe: dropping the returned future before it completes
    /// must not lose a packet or a closed-peer notification.
    fn wait_available_or_closed(
        &mut self,
    ) -> impl Future<Output = Result<Option<Address>, NetworkError>> + MaybeSend {
        async {
            self.wait_available().await?;
            Ok(None)
        }
    }
}

impl<T> NetworkReceive for &mut T
where
    T: NetworkReceive,
{
    fn wait_available(&mut self) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).wait_available()
    }

    fn recv_from(
        &mut self,
        buffer: &mut [u8],
    ) -> impl Future<Output = Result<(usize, Address), NetworkError>> {
        (*self).recv_from(buffer)
    }

    fn wait_available_or_closed(
        &mut self,
    ) -> impl Future<Output = Result<Option<Address>, NetworkError>> {
        (*self).wait_available_or_closed()
    }
}

/// A trait to listen for IPv6 multicast on supported network types
///
/// This is used for listening to groupcast messages
pub trait NetworkMulticast: MaybeSend {
    /// Join a multicast group with the specified address.
    fn join(&mut self, addr: IpAddr) -> impl Future<Output = Result<(), NetworkError>> + MaybeSend;

    /// Leave a multicast group with the specified address.
    fn leave(&mut self, addr: IpAddr)
        -> impl Future<Output = Result<(), NetworkError>> + MaybeSend;
}

impl<T> NetworkMulticast for &mut T
where
    T: NetworkMulticast,
{
    fn join(&mut self, addr: IpAddr) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).join(addr)
    }

    fn leave(&mut self, addr: IpAddr) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).leave(addr)
    }
}

/// A network implementation that does not support any network communication:
/// - Trying to send a packet always results in a `NetworkErrorCode::NoNetworkInterface` error.
/// - Trying to wait/receive a packet pends forever.
/// - Joining/leaving multicast groups is a no-op that always succeeds.
///
/// Useful when chaining multiple network interfaces together to serve as the last network interface in the chain.
pub struct NoNetwork;

impl NetworkSend for NoNetwork {
    async fn send_to(&mut self, _data: &[u8], _addr: Address) -> Result<(), NetworkError> {
        Err(NetworkErrorCode::NoNetworkInterface.into())
    }
}

impl NetworkReceive for NoNetwork {
    async fn wait_available(&mut self) -> Result<(), NetworkError> {
        core::future::pending().await
    }

    async fn recv_from(&mut self, _buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        core::future::pending().await
    }
}

impl NetworkMulticast for NoNetwork {
    async fn join(&mut self, _addr: IpAddr) -> Result<(), NetworkError> {
        Ok(())
    }

    async fn leave(&mut self, _addr: IpAddr) -> Result<(), NetworkError> {
        Ok(())
    }
}

/// A network endpoint that delegates to either `A` or `B`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum EitherNetwork<A, B> {
    First(A),
    Second(B),
}

impl<A: NetworkSend, B: NetworkSend> NetworkSend for EitherNetwork<A, B> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), NetworkError> {
        match self {
            Self::First(net) => net.send_to(data, addr).await,
            Self::Second(net) => net.send_to(data, addr).await,
        }
    }
}

impl<A: NetworkReceive, B: NetworkReceive> NetworkReceive for EitherNetwork<A, B> {
    async fn wait_available(&mut self) -> Result<(), NetworkError> {
        match self {
            Self::First(net) => net.wait_available().await,
            Self::Second(net) => net.wait_available().await,
        }
    }

    async fn wait_available_or_closed(&mut self) -> Result<Option<Address>, NetworkError> {
        match self {
            Self::First(net) => net.wait_available_or_closed().await,
            Self::Second(net) => net.wait_available_or_closed().await,
        }
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        match self {
            Self::First(net) => net.recv_from(buffer).await,
            Self::Second(net) => net.recv_from(buffer).await,
        }
    }
}

/// A network implementation that chains two network implementations together in a composite network interface.
///
/// This allows for e.g. a network implementation that can send/receive data to/from both a UDP and a TCP network interface - or -
/// with e.g. further chaining - from all of UDP, TCP and BTP network interfaces.
#[derive(Clone)]
pub struct ChainedNetwork<H, T, F> {
    pub handler_can_send: F,
    pub handler: H,
    pub next: T,
}

impl<H, T, F> ChainedNetwork<H, T, F> {
    /// Construct a chained handler that works as follows:
    /// - When a packet is about to be send, the `handler_can_send` function is called with the destination address.
    ///   If it returns `true`, the packet is sent via the `handler` network interface, otherwise it is sent via the `next` network interface.
    /// - When `wait_available` is called, the function waits until a packet is available on either network interface.
    /// - When `recv_from` is called, the function receives a packet from the first network interface that has a packet available,
    ///   or from the other one, should that one have a packet first meanwhile.
    pub const fn new(handler_can_send: F, handler: H, next: T) -> Self {
        Self {
            handler_can_send,
            handler,
            next,
        }
    }

    /// Chain itself with another handler.
    ///
    /// The returned chained handler works as follows:
    /// - When a packet is about to be send, the `handler_can_send` function is called with the destination address.
    ///   If it returns `true`, the packet is sent via the `handler` network interface, otherwise it is sent via `self`.
    /// - When `wait_available` is called, the function waits until a packet is available on either network interface.
    /// - When `recv_from` is called, the function receives a packet from the first network interface that has a packet available,
    ///   or from the other one, should that one have a packet first meanwhile.
    pub const fn chain<H2, F2>(
        self,
        handler_can_send: F2,
        handler: H2,
    ) -> ChainedNetwork<H2, Self, F2> {
        ChainedNetwork::new(handler_can_send, handler, self)
    }
}

impl<H, T, F> NetworkReceive for ChainedNetwork<H, T, F>
where
    H: NetworkReceive,
    T: NetworkReceive,
    F: MaybeSend,
{
    async fn wait_available(&mut self) -> Result<(), NetworkError> {
        let mut first = pin!(self.handler.wait_available());
        let mut second = pin!(self.next.wait_available());

        match select(&mut first, &mut second).await {
            Either::First(result) | Either::Second(result) => result,
        }
    }

    async fn wait_available_or_closed(&mut self) -> Result<Option<Address>, NetworkError> {
        let mut first = pin!(self.handler.wait_available_or_closed());
        let mut second = pin!(self.next.wait_available_or_closed());

        match select(&mut first, &mut second).await {
            Either::First(result) | Either::Second(result) => result,
        }
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        // Receive from one network, and switch to the other once that one has a packet
        // first: the packet of a network may also be gone before it is received
        // (e.g. that network was reset)
        let mut first = true;

        loop {
            if first {
                let mut recv = pin!(self.handler.recv_from(buffer));
                let mut other = pin!(self.next.wait_available());

                match select(&mut recv, &mut other).await {
                    Either::First(result) => break result,
                    Either::Second(result) => result?,
                }
            } else {
                let mut recv = pin!(self.next.recv_from(buffer));
                let mut other = pin!(self.handler.wait_available());

                match select(&mut recv, &mut other).await {
                    Either::First(result) => break result,
                    Either::Second(result) => result?,
                }
            }

            first = !first;
        }
    }
}

impl<H, T, F> NetworkSend for ChainedNetwork<H, T, F>
where
    H: NetworkSend,
    T: NetworkSend,
    F: Fn(&Address) -> bool + MaybeSend,
{
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), NetworkError> {
        if (self.handler_can_send)(&addr) {
            self.handler.send_to(data, addr).await
        } else {
            self.next.send_to(data, addr).await
        }
    }
}

impl<H, T, F> NetworkMulticast for ChainedNetwork<H, T, F>
where
    H: NetworkMulticast,
    T: NetworkMulticast,
    F: MaybeSend,
{
    async fn join(&mut self, addr: IpAddr) -> Result<(), NetworkError> {
        self.handler.join(addr).await?;
        self.next.join(addr).await
    }

    async fn leave(&mut self, addr: IpAddr) -> Result<(), NetworkError> {
        self.handler.leave(addr).await?;
        self.next.leave(addr).await
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    use crate::utils::futures::block_on;
    use crate::utils::timers::{with_timeout, Duration};

    /// Reports a packet, but has none to receive any more: e.g. it was reset in between.
    struct Gone;

    impl NetworkReceive for Gone {
        async fn wait_available(&mut self) -> Result<(), NetworkError> {
            Ok(())
        }

        async fn recv_from(
            &mut self,
            _buffer: &mut [u8],
        ) -> Result<(usize, Address), NetworkError> {
            core::future::pending().await
        }
    }

    /// Has one packet.
    struct One(Option<[u8; 3]>);

    impl NetworkReceive for One {
        async fn wait_available(&mut self) -> Result<(), NetworkError> {
            if self.0.is_none() {
                core::future::pending::<()>().await;
            }

            Ok(())
        }

        async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
            self.wait_available().await?;

            let packet = unwrap!(self.0.take());
            buffer[..packet.len()].copy_from_slice(&packet);

            Ok((packet.len(), Address::new()))
        }
    }

    /// Fails to wait for a packet.
    struct Failing;

    impl NetworkReceive for Failing {
        async fn wait_available(&mut self) -> Result<(), NetworkError> {
            Err(NetworkErrorCode::NoNetworkInterface.into())
        }

        async fn recv_from(
            &mut self,
            _buffer: &mut [u8],
        ) -> Result<(usize, Address), NetworkError> {
            core::future::pending().await
        }
    }

    /// Receive from `handler` chained with `next`: the packet of the one that has it.
    fn receive<H: NetworkReceive, T: NetworkReceive>(handler: H, next: T) {
        let mut network = ChainedNetwork::new(|_: &Address| true, handler, next);
        let mut buf = [0; 8];

        let received = block_on(with_timeout(
            Duration::from_secs(1),
            network.recv_from(&mut buf),
        ));

        assert!(matches!(received, Ok(Ok((3, _)))));
        assert_eq!(&buf[..3], &[1, 2, 3]);
    }

    /// A packet one network reported but no longer has does not keep the packet of
    /// the other one from being received.
    #[test]
    fn chained_receive_takes_the_other_packet_when_one_is_gone() {
        receive(Gone, One(Some([1, 2, 3])));
        receive(One(Some([1, 2, 3])), Gone);
    }

    /// An error while waiting on the other network ends the receive.
    #[test]
    fn chained_receive_returns_the_error_of_the_other_network() {
        let mut network = ChainedNetwork::new(|_: &Address| true, One(None), Failing);
        let mut buf = [0; 8];

        let received = block_on(with_timeout(
            Duration::from_secs(1),
            network.recv_from(&mut buf),
        ));

        assert!(matches!(received, Ok(Err(_))));
    }

    /// An error while waiting on either network ends the wait.
    #[test]
    fn chained_wait_returns_the_error_of_either_network() {
        let mut network = ChainedNetwork::new(|_: &Address| true, One(None), Failing);
        assert!(block_on(network.wait_available()).is_err());

        let mut network = ChainedNetwork::new(|_: &Address| true, Failing, One(None));
        assert!(block_on(network.wait_available()).is_err());
    }
}
