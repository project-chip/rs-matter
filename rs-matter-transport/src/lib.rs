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

//! The Matter transport: exchanges, sessions, MRP, UDP, TCP, BTP and mDNS.
//!
//! Besides the transport itself, the crate has what is built directly on it: the
//! message types of the Secure Channel protocol and the identifiers of BDX, which
//! the transport sends, parses and logs, and the IM client over `Exchange`.
#![cfg_attr(not(feature = "std"), no_std)]
#![allow(async_fn_in_trait)]
#![allow(unknown_lints)]
#![allow(clippy::uninlined_format_args)]
#![recursion_limit = "1024"]
// `cargo llvm-cov` sets `coverage_nightly` when it runs on a nightly toolchain;
// the test modules are then excluded from the coverage report
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

#[cfg(feature = "alloc")]
extern crate alloc;

// This mod MUST go first, so that the others see its macros.
pub(crate) mod fmt;

use core::fmt::Display;
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::pin::pin;

use domain::base::name::ToLabelIter;

use rand_core::Rng;

use crate::crypto::Crypto;
use crate::fabric::MAX_FABRICS;
#[cfg(feature = "groups")]
use crate::fabric::MAX_GROUPS_PER_FABRIC;
use crate::fmt::Bytes;
use crate::im::PROTO_ID_INTERACTION_MODEL;
use crate::network::mdns::{
    merge_resolve_candidate, score_ip_address_on_link, BrowseIds, MdnsBrowse, MdnsBrowseMatch,
    MdnsBrowseQuery, MdnsBrowseState, MdnsRemoteService, MdnsResolveState, ResolvedAddr,
    ResolvedNode, MAX_BROWSE_IDS, MAX_RESOLVE_CANDIDATES,
};
use crate::network::{MatterRemoteService, NetworkError, NetworkMulticast};
use crate::sc::{sc_write, OpCode, SCStatusCodes, StatusReport, PROTO_ID_SECURE_CHANNEL};
use crate::tlv::TLVElement;
use crate::utils::error::BufferError;
#[cfg(feature = "groups")]
use crate::utils::futures::select4;
use crate::utils::futures::{select, select3, Coalesce, Either};
use crate::utils::init::{init, Init};
#[cfg(feature = "groups")]
use crate::utils::ipv6::compute_group_multicast_addr;
use crate::utils::storage::{pooled::Buffers, ParseBuf, Vec, WriteBuf};
use crate::utils::timers::{with_timeout, Duration, Timer};

use crate::utils::sync::blocking::{CellMutex, Mutex};
use crate::utils::sync::{
    IfMultiMutex, IfMultiMutexGuard, IfMutex, MultiNotification, MultiSignal, Notification,
};
use rs_matter_node_core::MATTER_PORT;

use dedup::RxCtrState;
use error::RxError;
use exchange::{Exchange, ExchangeId, ExchangeState, MessageMeta, ResponderState, Role};
use network::{Address, IpAddr, Ipv6Addr, NetworkReceive, NetworkSend, SocketAddr, SocketAddrV6};
use packet::PacketHdr;
use proto_hdr::ProtoHdr;
use session::{
    Session, SessionMode, SessionState, Sessions, CASE_SESSIONS_PER_FABRIC, MAX_SESSIONS,
};

pub use self::case_setup::{CaseSetupTurn, CaseSetups};
use self::mrp::mrp_log;
use self::proto::{bdx, im, sc};

// The dependencies, under the names the code uses for them
use rs_matter_crypto as crypto;
#[cfg(feature = "groups")]
use rs_matter_crypto::group_keys;
use rs_matter_dm_core as dm;
#[cfg(feature = "groups")]
use rs_matter_dm_core::persist;
use rs_matter_node_core::{basic_info, fabric, icd};
use rs_matter_pairing as pairing;
use rs_matter_tlv as tlv;
use rs_matter_utils as utils;

pub use error::{PacketError, PacketErrorCode, TransportError, TransportErrorCode};

mod buffers;
mod case_setup;
pub mod dedup;
mod error;

pub mod exchange;
#[cfg(feature = "groups")]
pub mod groupcast;
mod host;
pub mod mrp;
pub mod network;
pub mod packet;
pub mod plain_hdr;
pub mod privacy;
pub mod proto;
pub mod proto_hdr;
pub mod session;

pub use buffers::{MatterBuffers, UdpBuffer, DEFAULT_LARGE_BUFFER_POOL_SIZE, UDP_BUFFER_SIZE};
pub use host::TransportHost;

pub const MATTER_SOCKET_BIND_ADDR: SocketAddr =
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MATTER_PORT, 0, 0));

#[cfg(feature = "groups")]
const MAX_GROUP_ADDRS: usize = MAX_FABRICS * MAX_GROUPS_PER_FABRIC + 1; // +1 for the IANA-assigned Groupcast address
/// Without multicast group support no group addresses are ever joined, so the
/// join-list is zero-capacity. Keeping the field (rather than gating it) avoids
/// splitting the in-place `Transport` initializer, and a `Vec<_, 0>` costs no
/// RAM.
#[cfg(not(feature = "groups"))]
const MAX_GROUP_ADDRS: usize = 0;

const ACCEPT_TIMEOUT_MS: u64 = 1000;

/// How long a reliable message received over UDP may wait to be taken by its exchange
/// before it is dropped, so that its sender retransmits it. As long as the time MRP gives
/// a receiver to acknowledge a message.
const RX_DROP_TIMEOUT_MS: u64 = 200;

pub const MAX_RX_BUF_SIZE: usize = crate::dm::IM_BUFFER_SIZE;

pub const MAX_TX_BUF_SIZE: usize = if crate::dm::IM_BUFFER_SIZE > network::MAX_RX_PACKET_SIZE {
    network::MAX_TX_LARGE_PACKET_SIZE
} else {
    network::MAX_TX_PACKET_SIZE
};

/// The maximum application payload of an incoming (RX) packet, i.e. the RX buffer
/// minus the two packet headers (plain + protocol) and the trailing AEAD tag.
pub const MAX_RX_PAYLOAD_SIZE: usize =
    MAX_RX_BUF_SIZE - PacketHdr::HDR_RESERVE - PacketHdr::TAIL_RESERVE;

/// The maximum application payload of an outgoing (TX) packet, i.e. the TX buffer
/// minus the two packet headers (plain + protocol) and the trailing AEAD tag.
pub const MAX_TX_PAYLOAD_SIZE: usize =
    MAX_TX_BUF_SIZE - PacketHdr::HDR_RESERVE - PacketHdr::TAIL_RESERVE;

/// The maximum application payload of an outgoing (TX) packet over UDP (and BTP),
/// i.e. the UDP packet size minus the two packet headers and the trailing AEAD tag.
pub const MAX_TX_UDP_PAYLOAD_SIZE: usize =
    network::MAX_TX_PACKET_SIZE - PacketHdr::HDR_RESERVE - PacketHdr::TAIL_RESERVE;

const _: () = core::assert!(MAX_TX_UDP_PAYLOAD_SIZE <= MAX_TX_PAYLOAD_SIZE);

/// Counts an exchange handler as waiting in `Exchange::accept` for as long as it lives.
pub(crate) struct Acceptor<'a>(&'a Transport);

impl<'a> Acceptor<'a> {
    pub(crate) fn new(transport: &'a Transport) -> Self {
        transport.acceptors.lock(|acceptors| *acceptors += 1);

        Self(transport)
    }
}

impl Drop for Acceptor<'_> {
    fn drop(&mut self) {
        self.0.acceptors.lock(|acceptors| *acceptors -= 1);
    }
}

/// Represents the state of the transport layer of a `Matter` instance.
pub struct Transport {
    /// Buffer for an incoming (RX) packet.
    // TODO: A small queue of RX packets, so that a packet over TCP or BTP which its
    // exchange is slow to take does not hold up the reception of all other packets.
    // Reliable packets over UDP are dropped instead (see `handle_unclaimed_rx_packet`).
    rx: IfMultiMutex<Packet<MAX_RX_BUF_SIZE>>,
    /// Buffer for an outgoing (TX) packet.
    tx: IfMultiMutex<Packet<MAX_TX_BUF_SIZE>>,
    /// List of currently joined group addresses, used for managing multicast group membership.
    /// Zero-capacity (and thus never populated) without the `groups` feature.
    group_addrs: IfMutex<Vec<Ipv6Addr, MAX_GROUP_ADDRS>>,
    /// Notification for when an exchange is dropped.
    exchange_dropped: Notification,
    /// A notification that the Matter mDNS services might have changed
    mdns_changed: Notification,
    /// The single in-flight mDNS resolve rendezvous, shared between [`Transport::resolve`]
    /// callers and the running mDNS responder.
    // TODO: A small queue of resolves, so that one that times out does not hold up
    // all the others.
    mdns_resolve: MultiSignal<MdnsResolveState>,
    /// The single in-flight mDNS browse rendezvous, shared between
    /// [`Transport::browse`] callers and the running mDNS responder.
    // TODO: A small queue of browses, as for the resolves.
    mdns_browse: MultiSignal<MdnsBrowseState>,
    /// How many [`MdnsResponder`]s are registered.
    mdns_responders: MultiSignal<u8>,
    /// The CASE sessions being established by [`Transport::initiate`].
    case_setups: CaseSetups,
    /// A notification that a session had been removed
    session_removed: MultiNotification,
    /// A notification that a Matter message was received or sent over a session -
    /// the "network activity" an Intermittently Connected Device stays active for.
    /// Single waiter: the ICD Management cluster handler.
    activity: Notification,
    /// A notification that a commissioning window was opened or closed (or expired).
    /// Waiters: the ICD Management cluster handler, and whatever drives the BLE
    /// commissioning transport.
    comm_window_changed: MultiNotification,
    /// A notification that the groups have been modified.
    /// Nothing waits for it without the `groups` feature.
    groups_modified: Notification,
    /// A notification that the CASE session resumption cache has been
    /// mutated and should be re-persisted by the background persist
    /// task (see `Matter::run_persist_resumption`).
    ///
    /// Kept as a field unconditionally (a zero-cost `Notification`) so the
    /// `new`/`init` constructors need no `case-resumption`-specific variant;
    /// only the notify/wait accessors are gated.
    #[cfg_attr(not(feature = "case-resumption"), allow(dead_code))]
    resumption_dirty: Notification,
    /// Counters for the messages crossing this node.
    counters: CellMutex<MessageCounters>,
    /// How many exchange handlers wait in `Exchange::accept` for a new exchange.
    acceptors: CellMutex<usize>,
    /// A notification that the fail-safe was armed or a commissioning window
    /// opened: a new deadline to expire them by.
    /// Single waiter: the timeout checks of the Interaction Model.
    timeouts_changed: Notification,
    /// The Session Active Interval this node advertises, if configured.
    sai: Option<u32>,
    /// Operational TCP capability currently bound for mDNS and session parameters.
    tcp_capability: CellMutex<crate::network::tcp::TcpCapability>,
    /// All sessions.
    ///
    /// `Matter` keeps the state of the node under this lock too, so that the sessions
    /// and the state of the node change together.
    sessions: Mutex<Sessions>,
}

impl Transport {
    /// Create a new `Transport` with empty RX and TX buffers, and the given device SAI/SII.
    #[inline(always)]
    pub const fn new(sai: Option<u32>) -> Self {
        Self {
            rx: IfMultiMutex::new(Packet::new()),
            tx: IfMultiMutex::new(Packet::new()),
            group_addrs: IfMutex::new(Vec::new()),
            exchange_dropped: Notification::new(),
            mdns_changed: Notification::new(),
            mdns_resolve: MultiSignal::new(MdnsResolveState::Idle),
            mdns_browse: MultiSignal::new(MdnsBrowseState::Idle),
            mdns_responders: MultiSignal::new(0),
            case_setups: CaseSetups::new(),
            session_removed: MultiNotification::new(),
            activity: Notification::new(),
            comm_window_changed: MultiNotification::new(),
            timeouts_changed: Notification::new(),
            sai,
            tcp_capability: CellMutex::new(crate::network::tcp::TcpCapability::None),
            sessions: Mutex::new(Sessions::new()),
            groups_modified: Notification::new(),
            resumption_dirty: Notification::new(),
            counters: CellMutex::new(MessageCounters::new()),
            acceptors: CellMutex::new(0),
        }
    }

    /// Initialize the transport state by initializing the RX and TX buffers, and setting up the exchange dropped notification.
    pub fn init(sai: Option<u32>) -> impl Init<Self> {
        init!(Self {
            rx <- IfMultiMutex::init(Packet::init()),
            tx <- IfMultiMutex::init(Packet::init()),
            group_addrs <- IfMutex::init(Vec::init()),
            exchange_dropped <- Notification::init(),
            mdns_changed <- Notification::init(),
            mdns_resolve <- MultiSignal::init(MdnsResolveState::Idle),
            mdns_browse <- MultiSignal::init(MdnsBrowseState::Idle),
            mdns_responders <- MultiSignal::init(0),
            case_setups <- CaseSetups::init(),
            session_removed <- MultiNotification::init(),
            activity <- Notification::init(),
            comm_window_changed <- MultiNotification::init(),
            timeouts_changed <- Notification::init(),
            sai,
            tcp_capability: CellMutex::new(
                crate::network::tcp::TcpCapability::None,
            ),
            sessions <- Mutex::init(Sessions::init()),
            groups_modified <- Notification::init(),
            resumption_dirty <- Notification::init(),
            counters: CellMutex::new(MessageCounters::new()),
            acceptors: CellMutex::new(0),
        })
    }

    /// The Session Active Interval this node advertises.
    pub(crate) fn sai(&self) -> u32 {
        self.sai.unwrap_or(mrp::MRP_BASE_RETRY_INTERVAL_MS)
    }

    /// Returns the operational TCP capability currently advertised over mDNS and session parameters.
    pub fn tcp_capability(&self) -> crate::network::tcp::TcpCapability {
        self.tcp_capability.lock(|capability| *capability)
    }

    /// Updates the operational TCP capability advertised over mDNS and session parameters.
    pub fn set_tcp_capability(&self, capability: crate::network::tcp::TcpCapability) {
        self.tcp_capability.lock(|s| *s = capability);
    }

    /// Set the fast polling interval of this node, if it is an ICD.
    pub fn set_icd_fast_poll_interval(&self, fast_poll_ms: u32) {
        self.with_sessions(|sessions| sessions.icd_fast_poll_ms = fast_poll_ms);
    }

    /// Run `f` with the sessions locked.
    pub fn with_sessions<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut Sessions) -> R,
    {
        self.sessions.lock(f)
    }

    /// Reset the transport state by clearing the RX buffer and the TX buffer
    /// NOTE: User should be careful _not_ to call this method while the transport layer and/or the built-in mDNS is running.
    pub fn reset(&self) -> Result<(), TransportError> {
        self.rx
            .try_lock()
            .map_err(|_| TransportErrorCode::InvalidState)?
            .buf
            .clear();
        self.tx
            .try_lock()
            .map_err(|_| TransportErrorCode::InvalidState)?
            .buf
            .clear();

        Ok(())
    }

    /// Return a reference to the transport RX buffer.
    ///
    /// Useful when external code (like i.e. a user-provided mDNS implementation)
    /// needs an RX buffer.
    pub fn rx_buffer(&self) -> PacketBufferExternalAccess<'_, MAX_RX_BUF_SIZE> {
        PacketBufferExternalAccess(&self.rx)
    }

    /// Return a reference to the transport TX buffer.
    ///
    /// Useful when external code (like i.e. a user-provided mDNS implementation)
    /// needs a TX buffer.
    pub fn tx_buffer(&self) -> PacketBufferExternalAccess<'_, MAX_TX_BUF_SIZE> {
        PacketBufferExternalAccess(&self.tx)
    }

    /// Notify that the Matter mDNS services _might_ have changed.
    pub fn notify_mdns_changed(&self) {
        self.mdns_changed.notify();
    }

    /// A hook for user code to wait for notification that the Matter mDNS services might have changed.
    ///
    /// Once this future resolves, user code is supposed to inspect the mDNS services for changes, and
    /// if there are changes, re-publish the changed mDNS services in an mDNS responder accordingly.
    ///
    /// Single waiter: the running mDNS responder, of which there is one at a time.
    pub fn wait_mdns(&self) -> impl Future<Output = ()> + '_ {
        self.mdns_changed.wait()
    }

    /// Notify that groups have changed (keys, key maps, or membership) and
    /// multicast registrations need updating.
    pub fn notify_groups_changed(&self) {
        self.groups_modified.notify();
    }

    /// Wait until the groups have changed (see [`Transport::notify_groups_changed`]).
    #[cfg(feature = "groups")]
    fn wait_groups_changed(&self) -> impl Future<Output = ()> + '_ {
        self.groups_modified.wait()
    }

    /// The message counters of this node.
    pub fn counters(&self) -> MessageCounters {
        self.counters.lock(|counters| *counters)
    }

    /// Notify that a Matter message was received or sent over a session.
    pub(crate) fn notify_activity(&self) {
        self.activity.notify();
    }

    /// Wait until a Matter message is received or sent over a session.
    ///
    /// This is the "network activity" that keeps an Intermittently Connected Device in
    /// active mode (see the ICD Management cluster's `ActiveModeThreshold`). Unencrypted
    /// packets that do not belong to a session (stray traffic on the Matter port) do not
    /// count.
    ///
    /// A single-waiter notification, consumed by the ICD Management cluster handler.
    pub fn wait_activity(&self) -> impl Future<Output = ()> + '_ {
        self.activity.wait()
    }

    /// Notify that a commissioning window was opened, closed, or expired.
    ///
    /// Also notifies the mDNS layer, as the commissionable service (dis)appears with it.
    pub fn notify_comm_window_changed(&self) {
        self.mdns_changed.notify();
        self.comm_window_changed.notify();
        self.timeouts_changed.notify();
    }

    /// Wait until a commissioning window is opened, closed, or expires
    /// (see `Matter::comm_window_state`).
    ///
    /// Only changes after this call count, so call it *before* reading the current
    /// `Matter::comm_window_state` and await the returned future afterwards: that
    /// way a change in between is not missed.
    ///
    /// Any number of waiters, as long as they all run in the same async task as each other
    /// (or else the notification busy-loops between the tasks).
    pub fn wait_comm_window_changed(&self) -> impl Future<Output = ()> + '_ {
        self.comm_window_changed.wait()
    }

    /// Notify that the fail-safe was armed (or re-armed), so that it may now
    /// expire earlier than it would have.
    ///
    /// Needed wherever an expiry deadline appears or moves earlier; one that
    /// goes away or moves later only costs the timeout checks a needless
    /// wake-up. A commissioning window opening is covered by
    /// [`Self::notify_comm_window_changed`].
    #[inline(never)]
    pub fn notify_timeouts_changed(&self) {
        self.timeouts_changed.notify();
    }

    /// Wait until the fail-safe is armed or a commissioning window opens.
    ///
    /// A single-waiter notification, consumed by the timeout checks of the
    /// Interaction Model.
    pub fn wait_timeouts_changed(&self) -> impl Future<Output = ()> + '_ {
        self.timeouts_changed.wait()
    }

    /// Notify that a session has been removed.
    pub fn notify_session_removed(&self) {
        self.session_removed.notify();
    }

    /// Wait until a session has been removed (see [`Transport::notify_session_removed`]).
    pub fn wait_session_removed(&self) -> impl Future<Output = ()> + '_ {
        self.session_removed.wait()
    }

    /// Notify that the CASE session resumption cache was mutated and
    /// should be re-persisted. Fired from every code path that inserts,
    /// rotates or evicts a `ResumableSession`.
    #[cfg(feature = "case-resumption")]
    pub fn notify_resumption_dirty(&self) {
        self.resumption_dirty.notify();
    }

    /// Wait until the CASE session resumption cache has been mutated
    /// (see [`Transport::notify_resumption_dirty`]). Used by the
    /// `Matter::run_persist_resumption` background task to
    /// know when to flush the cache to storage.
    #[cfg(feature = "case-resumption")]
    pub fn wait_resumption_dirty(&self) -> impl Future<Output = ()> + '_ {
        self.resumption_dirty.wait()
    }

    /// Resolve a Matter service instance's address over mDNS.
    ///
    /// Places a single resolve request into the shared rendezvous and waits up
    /// to `timeout_ms` for the running mDNS responder to fire the query and
    /// deposit a service answer. Multiple concurrent callers serialize: each waits for
    /// any in-flight resolve to finish before placing its own.
    ///
    /// Returns [`TransportErrorCode::NotFound`] if no service answer arrives within the timeout.
    /// If this future is dropped before completing, the rendezvous is reset so
    /// other callers can proceed.
    ///
    /// Requires a registered mDNS responder (see [`Self::mdns_responder`]). As
    /// one may still be coming up with the network, `timeout_ms` only starts
    /// once there is one, which is waited for up to
    /// [`Self::MDNS_READY_TIMEOUT_MS`].
    pub async fn resolve(
        &self,
        service: MatterRemoteService,
        timeout_ms: u32,
    ) -> Result<ResolvedNode, TransportError> {
        if !self.wait_mdns_ready().await {
            return Err(TransportErrorCode::NotFound.into());
        }

        // 1. Serialize with other resolvers and place the request.
        self.mdns_resolve
            .wait(|state| {
                if matches!(state, MdnsResolveState::Idle) {
                    *state = MdnsResolveState::Requested {
                        service: service.clone(),
                    };
                    Some(())
                } else {
                    None
                }
            })
            .await;

        // `wait` wakes nobody, so wake the responder waiting for a request.
        self.mdns_resolve.modify(|_| (true, ()));

        // 2. Ensure the slot is released however this future ends.
        let _guard = MdnsResolveGuard {
            signal: &self.mdns_resolve,
        };

        // 3. Wait for the responder to deposit our answer, or time out.
        let mut wait = pin!(self.mdns_resolve.wait(|state| match state {
            MdnsResolveState::Resolved {
                addrs,
                port,
                tcp_capable,
                sii,
                sai,
                sat,
                long_idle,
            } => {
                let mut node = ResolvedNode {
                    addrs: Vec::new(),
                    tcp_capable: *tcp_capable,
                    sii: *sii,
                    sai: *sai,
                    sat: *sat,
                    long_idle: *long_idle,
                };

                for candidate in addrs.iter() {
                    let _ = node.addrs.push(Self::scoped_socket_addr(
                        candidate.ip,
                        *port,
                        candidate.scope_id,
                    ));
                }

                Some(node)
            }
            _ => None,
        }));

        let mut timer = pin!(Timer::after(Duration::from_millis(timeout_ms as u64)));

        match select(&mut wait, &mut timer).await {
            Either::First(node) => Ok(node),
            Either::Second(_) => Err(TransportErrorCode::NotFound.into()),
        }
    }

    /// Responder-side: register an mDNS responder for as long as the returned
    /// handle lives.
    ///
    /// Part of the public responder contract: a third-party mDNS responder
    /// (living outside this crate) takes the resolve and browse requests
    /// through the handle, issues its own queries, and deposits the answers via
    /// [`Transport::try_deposit_mdns_resolve`] and
    /// [`Transport::try_deposit_mdns_browse`].
    ///
    /// Register only once the queries can reach the network: resolves start
    /// their timeout from then. Requests still in flight when the handle is
    /// dropped are handed back, for the next responder to take.
    pub fn mdns_responder(&self) -> MdnsResponder<'_> {
        self.mdns_responders.modify(|count| {
            *count = unwrap!(count.checked_add(1));

            (*count == 1, ())
        });

        MdnsResponder { transport: self }
    }

    /// Wait up to [`Self::MDNS_READY_TIMEOUT_MS`] for an mDNS responder to be
    /// registered. Returns `false` if none was.
    pub async fn wait_mdns_ready(&self) -> bool {
        let ready = self
            .mdns_responders
            .wait(|count| (*count > 0).then_some(()));

        with_timeout(
            Duration::from_millis(Self::MDNS_READY_TIMEOUT_MS as u64),
            ready,
        )
        .await
        .is_ok()
    }

    /// Wait until an mDNS responder is registered, with `present`, or until
    /// none is.
    pub async fn wait_mdns_responder(&self, present: bool) {
        self.mdns_responders
            .wait(|count| ((*count > 0) == present).then_some(()))
            .await
    }

    /// Whether an operational resolve is currently in flight.
    ///
    /// Used by mDNS implementations to poll-drive their resolve
    /// loop only while a request is outstanding.
    #[allow(dead_code)]
    pub fn mdns_resolve_in_flight(&self) -> bool {
        self.mdns_resolve
            .modify(|state| (false, matches!(state, MdnsResolveState::InFlight { .. })))
    }

    /// Deposit a discovered [`MdnsRemoteService`] against an in-flight resolve
    /// request, transitioning it to `Resolved` if the answer's instance name
    /// matches. Best-effort: a non-matching, address-less, or absent request is
    /// a no-op.
    ///
    /// The single resolve-deposit entry point shared by the builtin parser, the
    /// OS-backed responders, and any third-party responder - all hand it an
    /// [`MdnsRemoteService`] (the builtin lazily over the packet, the others over
    /// their native records).
    ///
    /// `local_ipv6` are the IPv6 addresses of the interface the responder is
    /// running on; they let an on-link peer address outrank an off-link one of
    /// the same kind (see [`score_ip_address_on_link`]). Pass `&[]` when they are
    /// not known - the OS-backed responders delegate the host records to a daemon
    /// and never see them.
    pub fn try_deposit_mdns_resolve<'a, I, A, T>(
        &self,
        answer: &MdnsRemoteService<I, A, T>,
        local_ipv6: &[Ipv6Addr],
    ) where
        I: ToLabelIter,
        A: Iterator<Item = IpAddr> + Clone,
        T: Iterator<Item = (&'a str, &'a str)> + Clone,
    {
        let Some(port) = answer.port else {
            return;
        };
        let scope_id = answer.scope_id;

        let (sii, sai, sat) = answer.session_params();
        let tcp_capable = answer.supports_tcp_server();
        let long_idle = answer.long_idle();

        let candidates = || {
            answer.addrs.clone().map(move |ip| ResolvedAddr {
                ip,
                scope_id,
                score: score_ip_address_on_link(&ip, local_ipv6),
            })
        };

        self.mdns_resolve.modify(|state| match state {
            MdnsResolveState::InFlight { service }
                if service.matches_instance(&answer.instance_name) =>
            {
                let mut addrs = Vec::new();

                for candidate in candidates() {
                    merge_resolve_candidate(&mut addrs, candidate);
                }

                if addrs.is_empty() {
                    // An address-less answer (e.g. a PTR-only record) leaves the
                    // request in flight for a later, complete one.
                    return (false, ());
                }

                *state = MdnsResolveState::Resolved {
                    addrs,
                    port,
                    tcp_capable,
                    sii,
                    sai,
                    sat,
                    long_idle,
                };
                (true, ())
            }
            // Already resolved (same in-flight target — the rendezvous is
            // single-slot) but not yet consumed: merge the new addresses into the
            // ranked list, so a backend that surfaces one address per callback
            // (zeroconf, Avahi) still ends up with alternatives to fall back to,
            // and a later IPv6 deposit still outranks an earlier IPv4 one.
            //
            // Preserve any session params already resolved: a per-address deposit
            // may carry no TXT (e.g. zeroconf's `ServiceDiscovery.txt` is
            // optional and can arrive only on a different callback than the
            // address), in which case `sii`/`sai`/`sat` are `None` here and would
            // otherwise clobber the good values from the earlier deposit.
            MdnsResolveState::Resolved {
                addrs,
                tcp_capable: cur_tcp,
                sii: cur_sii,
                sai: cur_sai,
                sat: cur_sat,
                long_idle: cur_long_idle,
                ..
            } => {
                let mut changed = false;

                // A later deposit may be the one carrying the TXT (some backends
                // surface addresses and TXT on separate callbacks), so an
                // advertised capability is latched, never cleared.
                *cur_tcp |= tcp_capable;
                *cur_long_idle |= long_idle;

                for candidate in candidates() {
                    changed |= merge_resolve_candidate(addrs, candidate);
                }

                *cur_sii = cur_sii.or(sii);
                *cur_sai = cur_sai.or(sai);
                *cur_sat = cur_sat.or(sat);

                (changed, ())
            }
            _ => (false, ()),
        });
    }

    /// Browse the mDNS network for every node matching `query`, calling `f` with
    /// each one, in ascending order: by commissionable instance id, or by
    /// compressed fabric ID and node ID.
    ///
    /// Browses in windows of `window_ms`, each collecting the few smallest
    /// matches above the last one reported, until a window comes back short; so
    /// `n` nodes take about `n / 6 + 1` windows. A commissionable node's
    /// addresses come from [`Self::resolve_commissionable_addrs`]; an operational
    /// node's from [`Self::resolve_operational_addrs`], and one on our fabric is
    /// reached with [`Exchange::initiate`].
    ///
    /// Concurrent browses serialize. Requires a running mDNS responder (e.g.
    /// `BuiltinMdns::run`).
    ///
    // TODO: A BLE/BTP equivalent is needed to discover wireless devices that
    // advertise commissionable over BLE rather than mDNS - future work.
    pub async fn browse<F>(
        &self,
        query: &MdnsBrowseQuery,
        window_ms: u32,
        mut f: F,
    ) -> Result<(), TransportError>
    where
        F: FnMut(MdnsBrowseMatch),
    {
        let mut after = None;

        loop {
            let guard = self
                .place_mdns_browse(MdnsBrowse {
                    query: query.clone(),
                    after,
                    ids: BrowseIds::new(),
                })
                .await;

            Timer::after(Duration::from_millis(window_ms as u64)).await;

            let mut ids = self.mdns_browse.modify(|state| {
                let ids = match core::mem::replace(state, MdnsBrowseState::Idle) {
                    MdnsBrowseState::Requested(browse) | MdnsBrowseState::InFlight(browse) => {
                        browse.ids
                    }
                    MdnsBrowseState::Idle => BrowseIds::new(),
                };

                (true, ids)
            });

            guard.disarm();

            ids.sort_unstable();
            ids.iter().copied().for_each(&mut f);

            match ids.last() {
                Some(last) if ids.len() == MAX_BROWSE_IDS => after = Some(*last),
                _ => return Ok(()),
            }
        }
    }

    /// Resolve the addresses of the commissionable node with instance id `id`
    /// (e.g. from [`Self::browse`]), best-scored first.
    pub async fn resolve_commissionable_addrs(
        &self,
        id: u64,
    ) -> Result<Vec<Address, MAX_RESOLVE_CANDIDATES>, TransportError> {
        self.resolve_addrs(MatterRemoteService::Commissionable { id })
            .await
    }

    /// Resolve the addresses of operational node `node_id` of the fabric with
    /// `compressed_fabric_id`, ours or not (e.g. from [`Self::browse`]),
    /// best-scored first.
    pub async fn resolve_operational_addrs(
        &self,
        compressed_fabric_id: u64,
        node_id: u64,
    ) -> Result<Vec<Address, MAX_RESOLVE_CANDIDATES>, TransportError> {
        self.resolve_addrs(MatterRemoteService::Operational {
            compressed_fabric_id,
            node_id,
        })
        .await
    }

    /// The addresses of `service`, best-scored first.
    async fn resolve_addrs(
        &self,
        service: MatterRemoteService,
    ) -> Result<Vec<Address, MAX_RESOLVE_CANDIDATES>, TransportError> {
        let resolved = self.resolve(service, Self::RESOLVE_TIMEOUT_MS).await?;

        let mut addrs = Vec::new();

        for addr in resolved.addrs.iter() {
            // Both are bounded by `MAX_RESOLVE_CANDIDATES`, so this cannot
            // overflow.
            let _ = addrs.push(Address::Udp(*addr));
        }

        Ok(addrs)
    }

    /// Place `browse` into the rendezvous once it is free (serializing with other
    /// browsers), returning a guard that frees it again if dropped armed.
    async fn place_mdns_browse(&self, browse: MdnsBrowse) -> MdnsBrowseGuard<'_> {
        let mut browse = Some(browse);

        self.mdns_browse
            .wait(|state| {
                if matches!(state, MdnsBrowseState::Idle) {
                    // `wait` may call this again only until it returns `Some`.
                    *state = MdnsBrowseState::Requested(unwrap!(browse.take()));
                    Some(())
                } else {
                    None
                }
            })
            .await;

        // `wait` wakes nobody, so wake the responder waiting for a request.
        self.mdns_browse.modify(|_| (true, ()));

        MdnsBrowseGuard {
            signal: &self.mdns_browse,
            armed: true,
        }
    }

    /// Whether a browse is currently in flight.
    ///
    /// Used by mDNS implementations to poll-drive their browse
    /// loop only while a request is outstanding.
    #[allow(dead_code)]
    pub fn mdns_browse_in_flight(&self) -> bool {
        self.mdns_browse
            .modify(|state| (false, matches!(state, MdnsBrowseState::InFlight(_))))
    }

    /// Deposit a discovered [`MdnsRemoteService`] against an in-flight browse
    /// request. Best-effort: a service not matching the request, one already
    /// collected, or one deposited with no request in flight is ignored.
    ///
    /// The single browse-deposit entry point shared by the builtin parser, the
    /// OS-backed responders, and any third-party responder - all hand it an
    /// [`MdnsRemoteService`].
    pub fn try_deposit_mdns_browse<'a, I, A, T>(&self, answer: &MdnsRemoteService<I, A, T>)
    where
        I: ToLabelIter,
        T: Iterator<Item = (&'a str, &'a str)> + Clone,
    {
        self.mdns_browse.modify(|state| {
            let MdnsBrowseState::InFlight(browse) = state else {
                return (false, ());
            };

            let Some(found) = browse.query.matching(answer) else {
                return (false, ());
            };

            if browse.after.is_none_or(|after| found > after)
                && !browse.ids.contains(&found)
                && browse.ids.push(found).is_err()
            {
                // Keep the smallest matches: past capacity, a smaller one
                // replaces the largest.
                if let Some(largest) = browse
                    .ids
                    .iter_mut()
                    .max()
                    .filter(|largest| **largest > found)
                {
                    *largest = found;
                }
            }

            (false, ())
        });
    }

    pub(crate) async fn accept_if<'a, F>(&'a self, mut f: F) -> Result<Exchange<'a>, TransportError>
    where
        F: FnMut(&Session, &ExchangeState, &Packet<MAX_RX_BUF_SIZE>) -> bool,
    {
        let exchange = self
            .rx
            .with(|packet| {
                // An empty buffer holds no packet: its peer and header are those of an earlier,
                // already consumed one.
                if packet.buf.is_empty() {
                    return None;
                }

                self.with_sessions(|sessions| {
                    let session = sessions.get_for_rx(&packet.peer, &packet.header.plain)?;
                    let exch_index = session.get_exch_for_rx(&packet.header.proto)?;

                    let matches = {
                        // `unwrap` is safe because the transport code is single threaded, and since we don't `await`
                        // after computing `exch_index` no code can remove the exchange from the session
                        let exch = unwrap!(session.exchanges[exch_index].as_ref());

                        matches!(exch.role, Role::Responder(ResponderState::AcceptPending))
                            && f(session, exch, packet)
                    };

                    if !matches {
                        return None;
                    }

                    // `unwrap` is safe because the transport code is single threaded, and since we don't `await`
                    // after computing `exch_index` no code can remove the exchange from the session
                    let exch = unwrap!(session.exchanges[exch_index].as_mut());

                    exch.role = Role::Responder(ResponderState::Owned);

                    let id = ExchangeId::new(session.id, exch_index);

                    debug!("Exchange {}: Accepted", id.display(session));

                    let exchange = Exchange::new(id, self);

                    Some(exchange)
                })
            })
            .await;

        Ok(exchange)
    }

    /// The CASE sessions being established.
    pub fn case_setups(&self) -> &CaseSetups {
        &self.case_setups
    }

    /// The mDNS resolve timeout used when auto-establishing a session
    /// (CASE operational resolve, or PASE commissionable resolve).
    /// Single-shot for now (no backoff re-query); see follow-ups.
    pub const RESOLVE_TIMEOUT_MS: u32 = 5_000;

    /// How long resolves and Check-Ins wait for an mDNS responder to be
    /// registered: long enough for a node to (re-)join its network after boot.
    pub const MDNS_READY_TIMEOUT_MS: u32 = 15_000;

    pub fn initiate_for_session<'a, C: Crypto>(
        &'a self,
        crypto: C,
        session_id: u32,
    ) -> Result<Exchange<'a>, TransportError> {
        self.with_sessions(|sessions| self.add_initiator_exchange(sessions, crypto, session_id))
    }

    fn add_initiator_exchange<'a, C: Crypto>(
        &'a self,
        sessions: &mut Sessions,
        crypto: C,
        session_id: u32,
    ) -> Result<Exchange<'a>, TransportError> {
        sessions
            .get(session_id)
            // Only active sessions initiate new exchanges
            .filter(|sess| sess.state() == SessionState::Active)
            .ok_or(TransportErrorCode::NoSession)?;

        let exch_id = sessions.get_next_exch_id(crypto)?;

        // `unwrap` is safe because we know we have a session or else the early return from above would've triggered
        // The reason why we call `get_for_node` twice is to ensure that we don't waste an `exch_id` in case
        // we don't have a session in the first place
        let session = unwrap!(sessions.get(session_id));

        let exch_index = session
            .add_exch(exch_id, Role::Initiator(Default::default()))
            .ok_or(TransportErrorCode::ResourceExhausted)?;

        let id = ExchangeId::new(session.id, exch_index);

        debug!("Exchange {}: Initiated", id.display(session));

        Ok(Exchange::new(id, self))
    }

    /// Create a new initiator exchange on a new plaintext session to
    /// the given peer address, evicting an existing session and retrying once if
    /// there is no space.
    ///
    /// Low-level primitive used to carry the first handshake message of PASE
    /// (`PaseInitiator`) or CASE (`CaseInitiator`).
    pub async fn initiate_plaintext<'a, C: Crypto>(
        &'a self,
        crypto: &C,
        peer_addr: Address,
    ) -> Result<Exchange<'a>, TransportError> {
        match self.try_initiate_plaintext(crypto, peer_addr) {
            Ok(exchange) => Ok(exchange),
            Err(e) if e.code() == TransportErrorCode::ResourceExhausted => {
                self.evict_some_session(crypto).await?;
                self.try_initiate_plaintext(crypto, peer_addr)
            }
            Err(e) => Err(e),
        }
    }

    /// Create a new plaintext session and initiate an exchange on it in one step.
    ///
    /// Fails immediately if there is no space for a new session.
    fn try_initiate_plaintext<'a, C: Crypto>(
        &'a self,
        crypto: C,
        peer_addr: Address,
    ) -> Result<Exchange<'a>, TransportError> {
        // Both under one lock, as the transport removes a plaintext session
        // without exchanges as soon as it sees one
        self.with_sessions(|sessions| {
            let session_id = Self::create_plaintext_session(sessions, &crypto, peer_addr)?;

            self.add_initiator_exchange(sessions, crypto, session_id)
        })
    }

    /// Create a new unsecured (plain-text) session to a given peer address.
    ///
    /// Returns the internal session ID.
    ///
    /// This is the low-level building block for controller-initiated communication
    /// (e.g. PASE/CASE initiator flows), analogous to the SDK's
    /// `SessionManager::CreateUnauthenticatedSession()`.
    fn create_plaintext_session<C: Crypto>(
        sessions: &mut Sessions,
        crypto: C,
        peer_addr: Address,
    ) -> Result<u32, TransportError> {
        let mut rand = crypto
            .rand()
            .map_err(|e| e.convert(TransportErrorCode::Crypto))?;

        let session = sessions.add(rand.next_u32(), false, peer_addr, None)?;

        // Generate ephemeral initiator node ID per spec:
        // "Randomly selected for each session by the initiator from the Operational Node ID range"
        // Operational Node ID range is 0x0000_0000_0000_0001 to 0xFFFF_FFEF_FFFF_FFFF
        // (Matter Core spec).
        const MAX_OPERATIONAL_NODE_ID: u64 = 0xFFFF_FFEF_FFFF_FFFF;
        let mut ephemeral_id = rand.next_u64();
        while ephemeral_id == 0 || ephemeral_id > MAX_OPERATIONAL_NODE_ID {
            ephemeral_id = rand.next_u64();
        }
        session.set_local_nodeid(ephemeral_id);

        let session_id = session.id;

        debug!(
            "Unsecured session {} created for peer {}",
            session_id, peer_addr
        );

        Ok(session_id)
    }

    pub(crate) async fn get_if_rx<F>(&self, f: F) -> PacketAccess<'_, MAX_RX_BUF_SIZE>
    where
        F: Fn(&Packet<MAX_RX_BUF_SIZE>) -> bool,
    {
        Self::get_if(&self.rx, f).await
    }

    pub(crate) async fn get_if_tx<F>(&self, f: F) -> PacketAccess<'_, MAX_TX_BUF_SIZE>
    where
        F: Fn(&Packet<MAX_TX_BUF_SIZE>) -> bool,
    {
        Self::get_if(&self.tx, f).await
    }

    async fn get_if<'b, F, const N: usize>(
        packet_mutex: &'b IfMultiMutex<Packet<N>>,
        f: F,
    ) -> PacketAccess<'b, N>
    where
        F: Fn(&Packet<N>) -> bool,
    {
        PacketAccess(packet_mutex.lock_if(f).await, false)
    }

    /// Build a `SocketAddr` from a resolved `(ip, port)`, attaching the IPv6
    /// `scope_id` (interface zone) so a **link-local** destination (`fe80::/10`)
    /// is routable.
    ///
    /// The scope is only meaningful — and only applied — for link-local IPv6;
    /// for any other address it is irrelevant and `SocketAddr::new` is used
    /// as-is.
    fn scoped_socket_addr(ip: IpAddr, port: u16, scope_id: u32) -> SocketAddr {
        match ip {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => {
                SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id))
            }
            _ => SocketAddr::new(ip, port),
        }
    }
}

/// Which transport a freshly established operational session should run over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum TransportPreference {
    /// UDP carrying MRP - the default operational transport, and the only one
    /// every Matter node is required to support.
    #[default]
    Mrp,
    /// TCP, for payloads too large to fit MRP.
    ///
    /// Requires the peer to have advertised TCP server support
    /// ([`ResolvedNode::tcp_capable`]). If it has not, establishment fails with
    /// `NoNetworkInterface` rather than quietly falling back to UDP -
    /// a silent downgrade would hand the caller a session that cannot carry what
    /// it asked to send.
    LargePayload,
}

/// A registered mDNS responder (see [`Transport::mdns_responder`]), through
/// which it takes the resolve and browse requests to serve.
#[must_use = "the responder is registered only while the handle lives"]
pub struct MdnsResponder<'a> {
    transport: &'a Transport,
}

impl MdnsResponder<'_> {
    /// Await the next pending mDNS resolve request, marking it in flight.
    ///
    /// Deposit the answers via [`Transport::try_deposit_mdns_resolve`] while
    /// [`Transport::mdns_resolve_in_flight`].
    pub async fn wait_resolve_request(&self) -> MatterRemoteService {
        self.transport
            .mdns_resolve
            .wait(|state| match state {
                MdnsResolveState::Requested { service } => {
                    let service = service.clone();
                    *state = MdnsResolveState::InFlight {
                        service: service.clone(),
                    };
                    Some(service)
                }
                _ => None,
            })
            .await
    }

    /// Await the next pending mDNS browse request, marking it in flight, and
    /// return what to browse for. Which matches the request takes is decided
    /// at deposit time.
    ///
    /// Deposit every service found via [`Transport::try_deposit_mdns_browse`]
    /// while [`Transport::mdns_browse_in_flight`].
    pub async fn wait_browse_request(&self) -> MdnsBrowseQuery {
        self.transport
            .mdns_browse
            .wait(
                |state| match core::mem::replace(state, MdnsBrowseState::Idle) {
                    MdnsBrowseState::Requested(browse) => {
                        let query = browse.query.clone();
                        *state = MdnsBrowseState::InFlight(browse);

                        Some(query)
                    }
                    other => {
                        *state = other;

                        None
                    }
                },
            )
            .await
    }
}

impl Drop for MdnsResponder<'_> {
    fn drop(&mut self) {
        let transport = self.transport;

        transport.mdns_responders.modify(|count| {
            *count -= 1;

            (*count == 0, ())
        });

        // Hand back what is in flight: nobody may be serving it any more. When
        // another responder is, it just takes it again.
        transport.mdns_resolve.modify(|state| {
            let MdnsResolveState::InFlight { service } = state else {
                return (false, ());
            };

            let service = service.clone();
            *state = MdnsResolveState::Requested { service };

            (true, ())
        });

        transport.mdns_browse.modify(|state| {
            match core::mem::replace(state, MdnsBrowseState::Idle) {
                MdnsBrowseState::InFlight(browse) => {
                    *state = MdnsBrowseState::Requested(browse);

                    (true, ())
                }
                other => {
                    *state = other;

                    (false, ())
                }
            }
        });
    }
}

/// Resets the mDNS resolve rendezvous to `Idle` on drop, waking the resolvers
/// waiting for it.
///
/// This guarantees that a [`Transport::resolve`] future, whether it is answered,
/// times out or is dropped, does not leave the single-slot rendezvous occupied
/// for other callers.
struct MdnsResolveGuard<'a> {
    signal: &'a MultiSignal<MdnsResolveState>,
}

impl Drop for MdnsResolveGuard<'_> {
    fn drop(&mut self) {
        self.signal.modify(|state| {
            if matches!(state, MdnsResolveState::Idle) {
                (false, ())
            } else {
                *state = MdnsResolveState::Idle;
                (true, ())
            }
        });
    }
}

/// Resets the mDNS browse rendezvous to `Idle` on drop, unless disarmed (the
/// browse analog of [`ResolveGuard`]).
struct MdnsBrowseGuard<'a> {
    signal: &'a MultiSignal<MdnsBrowseState>,
    armed: bool,
}

impl MdnsBrowseGuard<'_> {
    /// Leave the rendezvous as it is.
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for MdnsBrowseGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.signal.modify(|state| {
                if matches!(state, MdnsBrowseState::Idle) {
                    (false, ())
                } else {
                    *state = MdnsBrowseState::Idle;
                    (true, ())
                }
            });
        }
    }
}

impl Transport {
    pub(crate) async fn evict_some_session<C: Crypto>(
        &self,
        crypto: &C,
    ) -> Result<(), TransportError> {
        let mut tx = self.get_if_tx(|packet| packet.buf.is_empty()).await;
        tx.clear_on_drop(true); // By default, if an error occurs

        let evicted = self.write_evict_some_session_packet(crypto, &mut tx, true)?;

        if evicted {
            // Send it
            tx.clear_on_drop(false);

            Ok(())
        } else {
            Err(TransportErrorCode::ResourceExhausted.into())
        }
    }

    fn encode_packet<const N: usize, C: Crypto>(
        &self,
        crypto: &C,
        packet: &mut Packet<N>,
        session: Option<&mut Session>,
    ) -> Result<(), PacketError> {
        assert!(matches!(
            packet.tx_info.payload_state,
            TxPayloadState::NotEncoded { .. }
        ));

        let payload_end = packet.buf.len();

        if packet.tx_info.retransmission {
            mrp_log!(
                "\n<<SND {}\n      => Re-sending",
                Packet::<0>::display(&packet.peer, &packet.header),
            );
        } else {
            debug!(
                "\n<<SND {}\n      => Sending",
                Packet::<0>::display(&packet.peer, &packet.header),
            );
        }

        #[cfg(feature = "log-tlv-payload")]
        debug!(
            "{}",
            Packet::<0>::display_payload(
                &packet.header.proto,
                &packet.buf[packet.payload_start..payload_end]
            )
        );

        #[cfg(not(feature = "log-tlv-payload"))]
        trace!(
            "{}",
            Packet::<0>::display_payload(
                &packet.header.proto,
                &packet.buf[packet.payload_start..payload_end]
            )
        );

        unwrap!(packet.buf.resize_default(N));

        let mut wb = WriteBuf::new_with(&mut packet.buf, packet.payload_start, payload_end);
        if let Some(session) = session {
            session.encode(crypto, &packet.header, &mut wb)?;

            self.notify_activity();
        } else {
            packet.header.encode(crypto, None, 0, &mut wb)?;
        }

        let encoded_payload_start = wb.get_start();
        let encoded_payload_end = wb.get_tail();

        packet.payload_start = encoded_payload_start;
        packet.tx_info.payload_state = TxPayloadState::Encoded;
        packet.buf.truncate(encoded_payload_end);

        Ok(())
    }

    fn write_packet<const N: usize, C: Crypto, F>(
        &self,
        crypto: &C,
        packet: &mut Packet<N>,
        mut session: Option<&mut Session>,
        exchange_index: Option<usize>,
        encode: bool,
        payload_writer: F,
    ) -> Result<(), TransportError>
    where
        F: FnOnce(&mut WriteBuf) -> Result<Option<MessageMeta>, BufferError>,
    {
        // TODO: Resizing might be a bit expensive with large buffers
        // Resizing to `N` is always safe because it is a responsibility of the caller to ensure that N is <= `MAX_RX_BUF_SIZE`,
        // which is the size of `buf` vec
        unwrap!(packet.buf.resize_default(N));

        let mut wb = WriteBuf::new_with(
            &mut packet.buf,
            PacketHdr::HDR_RESERVE,
            PacketHdr::HDR_RESERVE,
        );

        let meta =
            payload_writer(&mut wb).map_err(|e| e.convert(TransportErrorCode::BufferTooSmall))?;
        let Some(meta) = meta else {
            packet.buf.clear();
            return Ok(());
        };

        let (start, end) = (wb.get_start(), wb.get_tail());

        packet.payload_start = start;
        packet.buf.truncate(end);

        meta.set_into(&mut packet.header.proto);

        if let Some(session) = &mut session {
            packet.header.plain = Default::default();

            // A packet encoded right away is sent right away too, so it is numbered now;
            // a queued one is sent when the TX loop sends it
            let (peer, retransmission, numbered) = if encode {
                let (peer, retransmission) =
                    session.pre_send(exchange_index, &mut packet.header)?;

                (peer, retransmission, true)
            } else {
                session.pre_send_queued(exchange_index, &mut packet.header)?
            };

            packet.peer = peer;
            packet.tx_info.retransmission = retransmission;
            packet.tx_info.payload_state = TxPayloadState::NotEncoded {
                session_id: session.id,
                exchange_index,
                numbered,
            };
        } else {
            if packet.header.plain.is_encrypted()
                || packet.header.plain.get_src_nodeid().is_none()
                || packet.header.proto.is_reliable()
            {
                // We can encode packets without a session only when they are unencrypted and do not need a retransmission
                Err(TransportErrorCode::NoSession)?;
            }

            let src_nodeid = packet.header.plain.get_src_nodeid();

            packet.header.plain = Default::default();

            packet.header.plain.sess_id = 0;
            packet.header.plain.ctr = 1;
            packet.header.plain.set_src_nodeid(None);
            packet.header.plain.set_dst_unicast_nodeid(src_nodeid);

            packet.header.proto.unset_initiator();
            packet.header.proto.adjust_reliability(false, &packet.peer);

            packet.tx_info.retransmission = false;
            packet.tx_info.payload_state = TxPayloadState::NotEncoded {
                session_id: 0,
                exchange_index: None,
                numbered: true,
            };
        }

        if encode {
            // The caller sends this packet itself, so it has to know that there is none
            self.encode_packet(crypto, packet, session).map_err(|e| {
                let code = match e.code() {
                    PacketErrorCode::Invalid => TransportErrorCode::InvalidMessage,
                    PacketErrorCode::BufferTooSmall => TransportErrorCode::BufferTooSmall,
                    PacketErrorCode::Crypto => TransportErrorCode::Crypto,
                };

                e.convert(code)
            })?;
        }

        Ok(())
    }

    fn write_evict_some_session_packet<const N: usize, C: Crypto>(
        &self,
        crypto: &C,
        packet: &mut Packet<N>,
        encode: bool,
    ) -> Result<bool, TransportError> {
        self.with_sessions(|sessions| {
            let id = sessions.get_session_for_eviction().map(|sess| sess.id);
            if let Some(id) = id {
                self.write_evict_session_packet(crypto, packet, sessions, id, encode)?;

                Ok(true)
            } else {
                error!("All sessions have active exchanges, cannot evict any session");

                Ok(false)
            }
        })
    }

    fn write_evict_session_packet<const N: usize, C: Crypto>(
        &self,
        crypto: &C,
        packet: &mut Packet<N>,
        sessions: &mut Sessions,
        id: u32,
        encode: bool,
    ) -> Result<(), TransportError> {
        packet.header.proto.exch_id = sessions.get_next_exch_id(crypto)?;
        packet.header.proto.set_initiator();

        // It is a responsibility of the caller to ensure that this method is called with a valid session ID
        let mut session = unwrap!(sessions.remove(id));
        self.notify_session_removed();

        debug!(
            "Evicting session {} [SID:{:x},RSID:{:x}]",
            session.id,
            session.get_local_sess_id(),
            session.get_peer_sess_id()
        );

        if !matches!(
            session.get_session_mode(),
            SessionMode::Pase { .. } | SessionMode::Case { .. }
        ) {
            // A `CloseSession` may only be sent within a PASE or CASE session
            return Ok(());
        }

        self.write_packet(crypto, packet, Some(&mut session), None, encode, |wb| {
            sc_write(wb, SCStatusCodes::CloseSession, &[])
        })?;

        Ok(())
    }
}

/// The Matter Transport Runner, responsible for running the network transport by processing incoming and ougoing packets
/// and thus also managing sessions and exchanges.
///
/// The transport runner works on the [`Transport`] of a node, and reaches the rest of the node - the
/// fabrics, for group messages - through [`TransportHost`].
pub struct TransportRunner<'a, C> {
    // Used for what is specific to multicast groups
    #[cfg_attr(not(feature = "groups"), allow(dead_code))]
    node: &'a dyn TransportHost,
    transport: &'a Transport,
    crypto: C,
}

impl<'a, C: Crypto> TransportRunner<'a, C> {
    /// Create a new `TransportRunner` instance for the given node and `Crypto` implementation.
    pub fn new(node: &'a dyn TransportHost, crypto: C) -> Self {
        Self {
            node,
            transport: node.transport(),
            crypto,
        }
    }

    /// Run the transport runner with the given network send, receive and multicast implementations.
    ///
    /// The `multicast` implementation is only used to manage group (multicast)
    /// membership, so without the `groups` feature it is accepted but never used.
    ///
    /// Only returns when `recv` fails. A packet that cannot be sent, or a received one
    /// that cannot be processed, is logged and dropped.
    pub async fn run<S, R, M>(
        &mut self,
        send: S,
        recv: R,
        #[cfg_attr(not(feature = "groups"), allow(unused_variables))] multicast: M,
    ) -> Result<(), NetworkError>
    where
        S: NetworkSend,
        R: NetworkReceive,
        M: NetworkMulticast,
    {
        info!("Running Matter transport");

        if CASE_SESSIONS_PER_FABRIC < 3 {
            warn!(
                "Only {} CASE sessions per fabric ({} sessions for {} fabrics), Matter requires 3: raise `max-sessions-*` or lower `max-fabrics-*`",
                CASE_SESSIONS_PER_FABRIC,
                MAX_SESSIONS,
                MAX_FABRICS
            );
        }

        // Do not remove this logging line or change its formatting.
        // C++ E2E tests rely on this log line to determine when the tested app is ready.
        info!("APP STATUS: Starting event loop");

        // Do not remove this logging line or change its formatting either.
        //
        // `waitForApplicationUp` in the harness
        // (`scripts/tests/chiptest/test_definition.py`) blocks until it has seen
        // *both* "APP STATUS: Starting event loop" and "mDNS service published:"
        // on the app's stdout, so the phrase has to appear at least once per
        // start.
        info!("mDNS service published: (app started)");

        // Its waiters are the RX and TX loops below, so they share one waker.
        let send = IfMutex::new(send);

        let mut rx = pin!(self.process_rx(recv, &send));
        let mut tx = pin!(self.process_tx(&send));
        let mut orphaned = pin!(self.process_orphaned());

        #[cfg(feature = "groups")]
        {
            let mut joined = self.transport().group_addrs.lock().await;
            let mut groups = pin!(self.process_groups(multicast, &mut joined));

            select4(&mut rx, &mut tx, &mut orphaned, &mut groups)
                .coalesce()
                .await
        }

        #[cfg(not(feature = "groups"))]
        {
            select3(&mut rx, &mut tx, &mut orphaned).coalesce().await
        }
    }

    /// Record a `GroupcastTesting` observation for a multicast group data
    /// message that failed decode/decryption, when the Groupcast listener
    /// testing mode is armed. See the Matter Core spec's `GroupcastTesting`
    /// command for the result classification.
    #[cfg(feature = "groups")]
    fn observe_group_rx_failure<const N: usize>(
        &self,
        packet: &Packet<N>,
        fabrics: &crate::fabric::Fabrics,
        e: &RxError,
    ) {
        use crate::groupcast;

        // Only multicast group *data* messages participate (not unicast
        // group-encrypted MCSP control messages)
        let Some(group_id) = packet.header.plain.get_dst_groupcast_nodeid() else {
            return;
        };

        let Some(mode) = self
            .node
            .groupcast_testing()
            .armed(groupcast::TestingOperation::Listener)
        else {
            return;
        };

        let (result, authenticated) = match e {
            // No candidate key was available to even attempt decryption
            RxError::NoSession => (groupcast::TestResult::NoAvailableKey, false),
            // Candidate key(s) were tried, none authenticated the message
            RxError::NotAuthenticated => (groupcast::TestResult::FailedAuth, false),
            // Authenticated, but a duplicate of an already-received message
            RxError::Duplicate => (groupcast::TestResult::MessageReplay, true),
            _ => (groupcast::TestResult::GeneralError, false),
        };

        self.node
            .groupcast_testing()
            .observe(groupcast::TestingObservation {
                src_ip: groupcast::TestingObservation::addr_ip(&packet.peer),
                dst_ip: Some(groupcast::TestingObservation::group_dst_ip(
                    fabrics,
                    mode.fab_idx,
                    group_id,
                )),
                // Per the Matter Core spec, the `GroupID` field is filled
                // from the request only when the message was properly
                // authenticated for the fabric under test
                group_id: authenticated.then_some(group_id),
                endpoint_id: None,
                cluster_id: None,
                element_id: None,
                access_allowed: None,
                result,
            });
    }

    #[cfg(feature = "groups")]
    async fn process_groups<M>(
        &self,
        mut multicast: M,
        joined: &mut Vec<Ipv6Addr, MAX_GROUP_ADDRS>,
    ) -> Result<(), NetworkError>
    where
        M: NetworkMulticast,
    {
        joined.clear();

        loop {
            let mut addr_op = None;

            self.node.with_fabrics(&mut |_, fabrics| {
                let group_addrs = || {
                    fabrics.iter().flat_map(|fabric| {
                        fabric.groups().iter().map(|group| {
                            // Groups with the `IanaAddr` Groupcast policy all
                            // share the IANA-assigned address; `PerGroup` ones
                            // (and legacy Groups-cluster entries, which behave
                            // as `PerGroup`) each use a fabric+group-scoped
                            // address. Duplicate enumeration of the shared
                            // address is fine - the join/leave reconciliation
                            // below is idempotent per address.
                            use crate::fabric::MulticastAddrPolicy;

                            match group.effective_mcast_policy() {
                                MulticastAddrPolicy::IanaAddr => {
                                    crate::utils::ipv6::IANA_GROUPCAST_MULTICAST_ADDR
                                }
                                MulticastAddrPolicy::PerGroup => {
                                    compute_group_multicast_addr(fabric.fabric_id(), group.group_id)
                                }
                            }
                        })
                    })
                };

                addr_op = if let Some(new_addr) = group_addrs().find(|addr| !joined.contains(addr))
                {
                    Some((new_addr, true))
                } else {
                    joined
                        .iter()
                        .find(|addr| !group_addrs().any(|a| a == **addr))
                        .map(|&removed_addr| (removed_addr, false))
                };
            });

            match addr_op {
                Some((new_addr, true)) => {
                    match multicast.join(new_addr.into()).await {
                        Ok(_) => {
                            debug!("Joined multicast group: {}", new_addr);
                            // `joined` should be able to contain theoretical maximum number of multicast address
                            // So this unwrap should be safe
                            unwrap!(joined.push(new_addr));
                        }
                        Err(e) => error!(
                            "Joining multicast group {} failed with error: {}",
                            new_addr, e
                        ),
                    }
                }
                Some((removed_addr, false)) => match multicast.leave(removed_addr.into()).await {
                    Ok(_) => {
                        debug!("Left multicast group: {}", removed_addr);
                        let index = joined
                            .iter()
                            .position(|&addr| addr == removed_addr)
                            .unwrap();
                        joined.swap_remove(index);
                    }
                    Err(e) => error!(
                        "Leaving multicast group {} failed with error: {}",
                        removed_addr, e
                    ),
                },
                None => {
                    self.transport().wait_groups_changed().await;
                }
            }
        }
    }

    async fn process_tx<S>(&self, send: &IfMutex<S>) -> Result<(), NetworkError>
    where
        S: NetworkSend,
    {
        loop {
            trace!("Waiting for outgoing packet");

            let mut tx = self
                .transport
                .get_if_tx(|packet| !packet.buf.is_empty())
                .await;
            tx.clear_on_drop(true);

            // Number, encode and send the packet under the send lock, so that packets
            // leave in the order of their counters (see `Session::assign_msg_ctr`)
            let mut send = send.lock().await;

            if let TxPayloadState::NotEncoded {
                session_id,
                exchange_index,
                numbered,
            } = tx.tx_info.payload_state
            {
                let encoded = self.transport.with_sessions(|sessions| {
                    let Some(session) = sessions.get_for_tx(session_id) else {
                        error!(
                            "TX packet has session ID {}, but no such session exists, dropping",
                            session_id
                        );

                        return false;
                    };

                    if !numbered {
                        session.assign_msg_ctr(exchange_index, &mut tx.header);
                    }

                    match self
                        .transport
                        .encode_packet(&self.crypto, &mut tx, Some(session))
                    {
                        Ok(()) => true,
                        Err(e) => {
                            // Only this packet is lost: its exchange sends it again, or
                            // gives up on it
                            error!(
                                "TX packet for session ID {} cannot be encoded, dropping: {:?}",
                                session_id, e
                            );

                            false
                        }
                    }
                });

                if !encoded {
                    continue;
                }
            }

            Self::netw_send(&mut *send, tx.peer, &tx.buf[tx.payload_start..], false).await;

            drop(send);

            if !tx.tx_info.retransmission {
                self.transport()
                    .counters
                    .lock(|counters| counters.record_sent(&tx.header.proto));
            }
        }
    }

    async fn process_rx<R, S>(&self, mut recv: R, send: &IfMutex<S>) -> Result<(), NetworkError>
    where
        R: NetworkReceive,
        S: NetworkSend,
    {
        loop {
            trace!("Waiting for incoming packet");

            if let Some(closed_addr) = recv.wait_available_or_closed().await? {
                self.handle_closed_peer(closed_addr);
                continue;
            }

            let mut rx = self
                .transport
                .get_if_rx(|packet| packet.buf.is_empty())
                .await;
            rx.clear_on_drop(true); // In case of error, or if the future is dropped

            // TODO: Resizing might be a bit expensive with large buffers
            // Resizing to `MAX_RX_BUF_SIZE` is always safe because the size of the `buf` vec `MAX_RX_BUF_SIZE`
            unwrap!(rx.buf.resize_default(MAX_RX_BUF_SIZE));

            let (len, peer) = Self::netw_recv(&mut recv, &mut rx.buf).await?;

            rx.peer = peer;
            rx.buf.truncate(len);
            rx.payload_start = 0;

            match self.handle_rx_packet(&mut rx, send).await {
                Ok(true) => {
                    // Leave the packet in place for its exchange, unless nobody can take it
                    if !self.handle_unclaimed_rx_packet(&mut rx) {
                        rx.clear_on_drop(false);
                    }
                }
                Ok(false) => {
                    // Drop the packet, as no further processing is necessary
                }
                Err(e) => {
                    // Drop the packet and report the unexpected error
                    error!("UNEXPECTED RX ERROR: {:?}", e);
                }
            }
        }
    }

    async fn process_orphaned(&self) -> Result<(), NetworkError> {
        let mut rx_accept_timeout = pin!(self.process_accept_timeout_rx());
        let mut rx_orphaned = pin!(self.process_orphaned_rx());
        let mut exch_dropped = pin!(self.process_dropped_exchanges());

        select3(&mut rx_accept_timeout, &mut rx_orphaned, &mut exch_dropped)
            .coalesce()
            .await
    }

    async fn process_accept_timeout_rx(&self) -> Result<(), NetworkError> {
        loop {
            // Only a received packet can time out waiting to be accepted, so there is
            // nothing to poll for while the RX buffer is empty
            trace!("Waiting for an RX packet");

            self.transport
                .rx
                .wait_until(|packet| !packet.buf.is_empty())
                .await;

            trace!("Waiting for accept timeout");

            let mut accept_timeout = pin!(self.transport.rx.with(|packet| {
                (self.handle_unclaimed_rx_packet(packet)
                    || self.handle_accept_timeout_rx_packet(packet))
                .then_some(())
            }));

            let mut timer = pin!(Timer::after(Duration::from_millis(50)));

            select(&mut accept_timeout, &mut timer).await;
        }
    }

    async fn process_orphaned_rx(&self) -> Result<(), NetworkError> {
        loop {
            trace!("Waiting for orphaned RX packets");

            self.transport()
                .rx
                .with(|packet| self.handle_orphaned_rx_packet(packet).then_some(()))
                .await;
        }
    }

    async fn process_dropped_exchanges(&self) -> Result<(), NetworkError> {
        loop {
            trace!("Waiting for dropped exchanges");

            let mut tx = self
                .transport
                .get_if_tx(|packet| packet.buf.is_empty())
                .await;
            tx.clear_on_drop(true); // In case of error, or if the future is dropped

            let wait = match self.handle_dropped_exchange(&mut tx) {
                Ok(wait) => {
                    tx.clear_on_drop(false);
                    wait
                }
                Err(e) => {
                    error!("UNEXPECTED RX ERROR: {:?}", e);
                    false
                }
            };

            drop(tx);

            if wait {
                // Marking an exchange as dropped always notifies `exchange_dropped`
                self.transport().exchange_dropped.wait().await;
            }
        }
    }

    async fn handle_rx_packet<const N: usize, S>(
        &self,
        packet: &mut Packet<N>,
        send: &IfMutex<S>,
    ) -> Result<bool, TransportError>
    where
        S: NetworkSend,
    {
        let payload_start = packet.payload_start;

        loop {
            let result = self.decode_packet(packet);

            if result.is_ok() {
                self.transport.notify_activity();
            }

            match result {
                Err(RxError::Duplicate) => {
                    if packet.header.plain.is_group_session() {
                        // Group messages are multicast and don't use MRP; silently discard duplicates
                        mrp_log!(
                            "\n>>RCV {}\n      => Duplicate group message, discarding",
                            packet
                        );
                    } else if !packet.peer.is_reliable()
                        && !MessageMeta::from(&packet.header.proto).is_standalone_ack()
                    {
                        // Numbered and sent under the send lock, so that the ack does not
                        // overtake a message numbered before it (see `Session::assign_msg_ctr`)
                        let mut send = send.lock().await;

                        let written = self.transport.with_sessions(|sessions| {
                            // The session may be gone, as the lock was awaited after the
                            // packet was decoded. Then there is nothing to acknowledge anymore
                            let Some(session) =
                                sessions.get_for_rx(&packet.peer, &packet.header.plain)
                            else {
                                return Ok(false);
                            };

                            if !session.needs_dup_ack(&packet.header) {
                                mrp_log!(
                                    "\n>>RCV {}\n      => Duplicate, acknowledged by our pending reply",
                                    packet
                                );

                                return Ok(false);
                            }

                            mrp_log!("\n>>RCV {}\n      => Duplicate, sending ACK", packet);

                            let ack = packet.header.plain.ctr;

                            packet.header.proto.toggle_initiator();
                            packet.header.proto.set_ack(Some(ack));

                            self.transport.write_packet(
                                &self.crypto,
                                packet,
                                Some(session),
                                None,
                                true,
                                |_| Ok(Some(OpCode::MRPStandAloneAck.into())),
                            )?;

                            Ok::<_, TransportError>(true)
                        })?;

                        if written {
                            Self::netw_send(
                                &mut *send,
                                packet.peer,
                                &packet.buf[packet.payload_start..],
                                true,
                            )
                            .await;
                        }
                    } else {
                        mrp_log!("\n>>RCV {}\n      => Duplicate, discarding", packet);
                    }
                }
                Err(RxError::NoSpaceSessions) => {
                    let meta = MessageMeta::from(&packet.header.proto);

                    if !packet.header.plain.is_encrypted() && meta.opens_unsecured_session() {
                        if self
                            .transport
                            .evict_some_session(&self.crypto)
                            .await
                            .is_ok()
                        {
                            // A session slot was freed, so decode the packet again to take it.
                            // Decoding a plaintext packet doesn't modify the buffer, so
                            // restoring the payload start is enough.
                            packet.payload_start = payload_start;
                            continue;
                        }

                        if meta.is_new_session() {
                            warn!(
                                "\n>>RCV {}\n      => No space for a new unencrypted session, sending Busy",
                                packet
                            );

                            let ack = packet.header.plain.ctr;

                            packet.header.proto.toggle_initiator();
                            packet.header.proto.set_ack(Some(ack));

                            self.transport.write_packet(
                                &self.crypto,
                                packet,
                                None,
                                None,
                                true,
                                |wb| sc_write(wb, SCStatusCodes::Busy, &[0xF4, 0x01]),
                            )?;

                            Self::netw_send(
                                &mut *send.lock().await,
                                packet.peer,
                                &packet.buf[packet.payload_start..],
                                true,
                            )
                            .await;
                        } else {
                            // A Check-In: no answer, `Busy` or other
                            warn!(
                                "\n>>RCV {}\n      => No space for a new unencrypted session, dropping",
                                packet
                            );
                        }
                    } else {
                        error!(
                            "\n>>RCV {}\n      => No space for a new encrypted session, dropping",
                            packet
                        );
                    }
                }
                Err(RxError::NoSpaceExchanges) => {
                    // TODO: Before closing the session, try to take other measures:
                    // - For CASESigma1 & PBKDFParamRequest - send Busy instead
                    // - For Interaction Model interactions that do need an ACK - send IM Busy,
                    //   wait for ACK and retransmit without releasing the RX buffer, potentially
                    //   blocking all other interactions

                    error!(
                        "\n>>RCV {}\n      => No space for a new exchange, closing session",
                        packet
                    );

                    self.transport.with_sessions(|sessions| {
                        // `unwrap` is safe because we know we have a session.
                        // If we didn't have a session, the error code would've been `NoSession`
                        //
                        // Also, since the transport code is single threaded, and since we don't `await`
                        // after decoding the packet, no code can the session
                        let session_id =
                            unwrap!(sessions.get_for_rx(&packet.peer, &packet.header.plain)).id;

                        packet.header.proto.exch_id = sessions.get_next_exch_id(&self.crypto)?;
                        packet.header.proto.set_initiator();

                        // See above why `unwrap` is safe
                        let mut session = unwrap!(sessions.remove(session_id));
                        self.transport().notify_session_removed();

                        self.transport.write_packet(
                            &self.crypto,
                            packet,
                            Some(&mut session),
                            None,
                            true,
                            |wb| sc_write(wb, SCStatusCodes::CloseSession, &[]),
                        )
                    })?;

                    Self::netw_send(
                        &mut *send.lock().await,
                        packet.peer,
                        &packet.buf[packet.payload_start..],
                        true,
                    )
                    .await;
                }
                Err(RxError::NoExchange) => {
                    mrp_log!(
                        "\n>>RCV {}\n      => No valid exchange found, dropping",
                        packet
                    );
                }
                Err(RxError::NotEncrypted) => {
                    warn!(
                        "\n>>RCV {}\n      => Not allowed unencrypted, dropping",
                        packet
                    );
                }
                Err(RxError::NoSession) => {
                    // A message on a session we don't have (e.g. one we lost to a
                    // reboot) is dropped without an answer: nothing about it can be
                    // authenticated, and the protocol defines no reply. The peer
                    // gives up on the session once its retransmissions run out.
                    mrp_log!(
                        "\n>>RCV {}\n      => No valid session found, dropping",
                        packet
                    );
                }
                #[cfg(feature = "groups")]
                Err(RxError::NotAuthenticated) => {
                    debug!(
                        "\n>>RCV {}\n      => No group key can decrypt it, dropping",
                        packet
                    );
                }
                Err(RxError::Packet(e)) => {
                    debug!(
                        "\n>>RCV {}\n      => Cannot be decoded ({:?}), dropping",
                        packet, e
                    );
                }
                Err(RxError::Failed(e)) => {
                    debug!("\n>>RCV {}\n      => Error ({:?}), dropping", packet, e);
                }
                Ok(new_exchange) => {
                    let meta = MessageMeta::from(&packet.header.proto);

                    if meta.is_standalone_ack() {
                        // No need to propagate this further
                        debug!("\n>>RCV {}\n      => Standalone Ack, dropping", packet);
                    } else if meta.is_sc_status()
                        && Self::is_sc_status_code(
                            &mut packet.buf[packet.payload_start..],
                            SCStatusCodes::CloseSession,
                        )
                    {
                        warn!(
                            "\n>>RCV {}\n      => Close session received, removing this session",
                            packet
                        );

                        self.transport.with_sessions(|sessions| {
                            if let Some(session_id) = sessions
                                .get_for_rx(&packet.peer, &packet.header.plain)
                                .map(|sess| sess.id)
                            {
                                sessions.remove(session_id);
                                self.transport().notify_session_removed();
                            }
                        });
                    } else {
                        self.transport()
                            .counters
                            .lock(|counters| counters.record_recv(&packet.header.proto));

                        debug!(
                            "\n>>RCV {}\n      => Processing{}",
                            packet,
                            if new_exchange { " (new exchange)" } else { "" }
                        );

                        #[cfg(feature = "log-tlv-payload")]
                        debug!(
                            "{}",
                            Packet::<0>::display_payload(
                                &packet.header.proto,
                                &packet.buf
                                    [core::cmp::min(packet.payload_start, packet.buf.len())..]
                            )
                        );

                        #[cfg(not(feature = "log-tlv-payload"))]
                        trace!(
                            "{}",
                            Packet::<0>::display_payload(
                                &packet.header.proto,
                                &packet.buf
                                    [core::cmp::min(packet.payload_start, packet.buf.len())..]
                            )
                        );

                        return Ok(true);
                    }
                }
            }

            break;
        }

        Ok(false)
    }

    /// Drop a reliable packet received over UDP which nobody takes in time, as if the
    /// network had lost it, so that its sender retransmits it.
    ///
    /// A packet which opens a new exchange is dropped at once if no handler waits to accept
    /// it, any other packet once it waited `RX_DROP_TIMEOUT_MS` for its exchange. Holding
    /// it longer would hold up all other packets, including the ACKs that busy handlers
    /// wait for to finish their exchanges.
    ///
    /// Return `true` if the packet was dropped.
    fn handle_unclaimed_rx_packet<const N: usize>(&self, packet: &mut Packet<N>) -> bool {
        if packet.buf.is_empty() {
            return false;
        }

        let Some(undo) = packet.rx_undo.as_ref() else {
            return false;
        };

        let no_acceptors = self.transport.acceptors.lock(|acceptors| *acceptors == 0);

        let outcome = self.transport.with_sessions(|sessions| {
            let session = sessions.get_for_rx(&packet.peer, &packet.header.plain)?;
            let exch_index = session.get_exch_for_rx(&packet.header.proto)?;
            let exchange = session.exchanges.get(exch_index)?.as_ref()?;

            let unclaimed = no_acceptors
                && exchange.role == Role::Responder(ResponderState::AcceptPending)
                || exchange.mrp.has_rx_timed_out(RX_DROP_TIMEOUT_MS);

            if !unclaimed {
                return None;
            }

            if !session.unreceive(exch_index, undo, packet.header.plain.ctr) {
                return Some(None);
            }

            // A plaintext session without exchanges is of no use
            let idle_plaintext = *session.get_session_mode() == SessionMode::PlainText
                && session.exchanges.iter().all(Option::is_none);

            Some(Some(idle_plaintext))
        });

        match outcome {
            Some(Some(idle_plaintext)) => {
                mrp_log!(
                    "\n>>RCV {}\n      => Not taken in time, dropping for the peer to retransmit",
                    packet
                );

                packet.buf.clear();

                if idle_plaintext {
                    // The transport removes it
                    self.transport.exchange_dropped.notify();
                }

                true
            }
            Some(None) => {
                // Acknowledged meanwhile
                packet.rx_undo = None;

                false
            }
            None => false,
        }
    }

    fn handle_accept_timeout_rx_packet<const N: usize>(&self, packet: &mut Packet<N>) -> bool {
        if packet.buf.is_empty() {
            return false;
        }

        self.transport.with_sessions(|sessions| {
            let Some(session) = sessions.get_for_rx(&packet.peer, &packet.header.plain) else {
                return false;
            };

            let Some(exch_index) = session.get_exch_for_rx(&packet.header.proto) else {
                return false;
            };

            // `unwrap` is safe because we know we have a session and an exchange, or else the early returns from above would've triggered
            let exchange = unwrap!(session.exchanges[exch_index].as_mut());

            if !matches!(
                exchange.role,
                Role::Responder(ResponderState::AcceptPending)
            ) || !exchange.mrp.has_rx_timed_out(ACCEPT_TIMEOUT_MS)
            {
                return false;
            }

            mrp_log!(
                "\n>>RCV {}\n => Accept timeout, marking exchange as dropped",
                packet
            );

            exchange.role = Role::Responder(ResponderState::Dropped);
            packet.buf.clear();
            self.transport().exchange_dropped.notify();

            true
        })
    }

    fn handle_orphaned_rx_packet<const N: usize>(&self, packet: &mut Packet<N>) -> bool {
        if packet.buf.is_empty() {
            return false;
        }

        self.transport.with_sessions(|sessions| {
            let Some(session) = sessions.get_for_rx(&packet.peer, &packet.header.plain) else {
                mrp_log!("\n>>RCV {}\n => No session, dropping", packet);

                packet.buf.clear();
                return true;
            };

            let Some(exch_index) = session.get_exch_for_rx(&packet.header.proto) else {
                mrp_log!("\n>>RCV {}\n => No exchange, dropping", packet);

                packet.buf.clear();
                return true;
            };

            // `unwrap` is safe because we know we have a session and an exchange, or else the early returns from above would've triggered
            let exchange = unwrap!(session.exchanges[exch_index].as_mut());

            if exchange.role.is_dropped_state() {
                mrp_log!(
                    "\n>>RCV {}\n => Owned by orphaned dropped {}, dropping packet",
                    packet,
                    ExchangeId::new(session.id, exch_index)
                );

                packet.buf.clear();
                return true;
            }

            false
        })
    }

    fn handle_dropped_exchange<const N: usize>(
        &self,
        packet: &mut Packet<N>,
    ) -> Result<bool, TransportError> {
        self.transport.with_sessions(|sessions| {
            let exch = sessions
                .get_exch(|_, exch| exch.role.is_dropped_state() && exch.mrp.is_retrans_pending())
                .map(|(sess, exch_index)| (sess.id, exch_index, true))
                .or_else(|| {
                    sessions
                        .get_exch(|_, exch| {
                            exch.role.is_dropped_state() && !exch.mrp.is_retrans_pending()
                        })
                        .map(|(sess, exch_index)| (sess.id, exch_index, false))
                });

            let Some((session_id, exch_index, close_session)) = exch else {
                // `packet` is the only TX buffer and it is empty, so no packet waiting
                // to be sent refers to a plaintext session any more
                if sessions.remove_idle_plaintext() > 0 {
                    self.transport.notify_session_removed();
                }

                return Ok(exch.is_none());
            };

            let exchange_id = ExchangeId::new(session_id, exch_index);

            if close_session {
                // Found a dropped exchange which has an incomplete (re)transmission
                // Close the whole session

                error!(
                    "Dropped exchange {}: Closing session because the exchange cannot be closed cleanly",
                    exchange_id.display(unwrap!(sessions.get(session_id))) // Session exists or else we wouldn't be here
                );

                // Encoded right away: the session is gone by the time the TX loop gets to the packet
                self.transport.write_evict_session_packet(&self.crypto, packet, sessions, session_id, true)?;
            } else {
                // Found a dropped exchange which has no outstanding (re)transmission
                // Send a standalone ACK if necessary and then close it

                // `unwrap` is safe because we know we have a session and an exchange, or else the early returns from above would've triggered
                let session = unwrap!(sessions.get(session_id));
                // Ditto
                let exchange = unwrap!(session.exchanges[exch_index].as_mut());

                if exchange.mrp.is_ack_pending() {
                    self.transport.write_packet(&self.crypto, packet,
                        Some(session),
                        Some(exch_index),
                        false,
                        |_| Ok(Some(OpCode::MRPStandAloneAck.into())),
                    )?;
                }

                warn!("Dropped exchange {}: Closed", exchange_id.display(session));
                session.exchanges[exch_index] = None;
            }

            Ok(exch.is_none())
        })
    }

    fn decode_packet<const N: usize>(&self, packet: &mut Packet<N>) -> Result<bool, RxError> {
        #[cfg(feature = "groups")]
        let mut group = false;

        let result = self.transport.with_sessions(|sessions| {
            packet.header.reset();
            packet.rx_undo = None;

            let mut pb = ParseBuf::new(&mut packet.buf[packet.payload_start..]);
            packet.header.plain.decode(&mut pb)?;

            let set_payload = |packet: &mut Packet<N>, (start, end)| {
                packet.payload_start = start;
                packet.buf.truncate(end);
            };

            // The source node ID of a privacy-encoded header is obfuscated, so
            // it cannot pick a session: only a group key can reveal it
            #[cfg(feature = "groups")]
            if packet.header.plain.is_group_session() && packet.header.plain.is_privacy() {
                group = true;

                return Ok(false);
            }

            if let Some(session) = sessions.get_for_rx(&packet.peer, &packet.header.plain) {
                // Found existing session: decode, indicate packet payload slice and process further

                let payload_range =
                    session.decode_remaining(&self.crypto, &mut packet.header, pb)?;
                set_payload(packet, payload_range);

                // Only the Secure Channel messages, which set up the sessions, may come
                // unencrypted
                if !packet.header.plain.is_encrypted()
                    && packet.header.proto.proto_id != PROTO_ID_SECURE_CHANNEL
                {
                    return Err(RxError::NotEncrypted);
                }

                return session.post_recv_undoable(
                    &packet.peer,
                    &packet.header,
                    &mut packet.rx_undo,
                );
            }

            // No existing session: we either have to create one, or return an error

            if !packet.header.plain.is_encrypted() {
                // Unencrypted packets can be decoded without a session, and we need to anyway do that
                // in order to determine (based on proto hdr data) whether to create a new session or not
                packet
                    .header
                    .decode_remaining(&self.crypto, None, 0, &mut pb)?;
                packet.header.proto.adjust_reliability(true, &packet.peer);

                let payload_range = pb.slice_range();
                set_payload(packet, payload_range);

                if MessageMeta::from(&packet.header.proto).opens_unsecured_session() {
                    // New unencrypted sessions are only created for the messages
                    // opening one: `PBKDFParamRequest`, `CASESigma1`, and the
                    // Check-Ins of the ICDs we are a client of

                    let mut rand = self.crypto.rand()?;

                    let session = sessions
                        .add(
                            rand.next_u32(),
                            false,
                            packet.peer,
                            packet.header.plain.get_src_nodeid(),
                        )
                        .map_err(|_| RxError::NoSpaceSessions)?;

                    // Session created successfully: decode, indicate packet payload slice and process further
                    return session.post_recv_undoable(
                        &packet.peer,
                        &packet.header,
                        &mut packet.rx_undo,
                    );
                }
            } else {
                #[cfg(feature = "groups")]
                if packet.header.plain.is_group_session() {
                    // Group (multicast) message: needs the fabrics
                    group = true;

                    return Ok(false);
                }

                // Encrypted unicast packet with no matching session — cannot be decoded
                set_payload(packet, (0, 0));
            }

            Err(RxError::NoSession)
        });

        #[cfg(feature = "groups")]
        if group {
            return self.decode_group_packet(packet);
        }

        result
    }

    /// Derive the keys of a group message on-the-fly and decrypt it.
    #[cfg(feature = "groups")]
    fn decode_group_packet<const N: usize>(&self, packet: &mut Packet<N>) -> Result<bool, RxError> {
        let mut result = None;

        self.node.with_fabrics(&mut |sessions, fabrics| {
            result = Some(
                match sessions.get_or_create_for_group_rx(&self.crypto, fabrics, packet) {
                    Ok((session, (start, end))) => {
                        packet.payload_start = start;
                        packet.buf.truncate(end);

                        session.post_recv(&packet.peer, &packet.header)
                    }
                    Err(e) => {
                        // When the Groupcast listener testing mode is
                        // armed, report failed multicast group messages
                        // as `GroupcastTesting` observations (turned
                        // into events by the Groupcast handler)
                        self.observe_group_rx_failure(packet, fabrics, &e);

                        Err(e)
                    }
                },
            );
        });

        unwrap!(result)
    }

    /// Whether `payload` is a Secure Channel Status Report carrying `code`.
    fn is_sc_status_code(payload: &mut [u8], code: SCStatusCodes) -> bool {
        let mut pb = ParseBuf::new(payload);

        StatusReport::read(&mut pb).is_ok_and(|report| {
            report.proto_id == PROTO_ID_SECURE_CHANNEL as u32 && report.proto_code == code as u16
        })
    }

    async fn netw_recv<R>(mut recv: R, buf: &mut [u8]) -> Result<(usize, Address), NetworkError>
    where
        R: NetworkReceive,
    {
        match recv.recv_from(buf).await {
            Ok((len, addr)) => {
                trace!("\n>>RCV {} {}B:\n     {}", addr, len, Bytes(&buf[..len]));

                Ok((len, addr))
            }
            Err(e) => {
                error!("FAILED network recv: {:?}", e);

                Err(e)
            }
        }
    }

    /// Send a packet with the locked `send`.
    ///
    /// A failure is only logged. It is normal, e.g. when the peer's network is not
    /// reachable, and must not end the transport. The sender notices it by the
    /// missing acknowledgement.
    // TODO: Provide the error as a feedback to the packet creator instead, in the mutex data
    async fn netw_send<S>(send: &mut S, peer: Address, data: &[u8], system: bool)
    where
        S: NetworkSend,
    {
        match send.send_to(data, peer).await {
            Ok(_) => {
                trace!(
                    "\n<<SND {} {}B{}: {}",
                    peer,
                    data.len(),
                    if system { " (system)" } else { "" },
                    Bytes(data)
                );
            }
            Err(e) => {
                error!(
                    "\n<<SND {} {}B{} !FAILED!: {:?}",
                    peer,
                    data.len(),
                    if system { " (system)" } else { "" },
                    e
                );
            }
        }
    }

    fn handle_closed_peer(&self, addr: Address) {
        let canonical = addr.canonical();
        let removed = self.transport().with_sessions(|sessions| {
            sessions.remove_where(|sess| sess.get_peer_addr().canonical() == canonical)
        });
        if removed > 0 {
            info!("Peer {} closed; removed {} session(s)", addr, removed);
            self.transport().notify_session_removed();
        }
    }

    #[inline(always)]
    const fn transport(&self) -> &Transport {
        self.transport
    }
}

#[derive(Copy, Clone, Default, PartialEq, Eq, Debug, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum TxPayloadState {
    #[default]
    Encoded,
    NotEncoded {
        session_id: u32,
        /// The index of the message's exchange in its session, if it has one
        exchange_index: Option<usize>,
        /// Whether the message has its counter already; if not, it is numbered right
        /// before it is sent (see `Session::assign_msg_ctr`)
        numbered: bool,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct TxInfo {
    pub(crate) retransmission: bool,
    pub(crate) payload_state: TxPayloadState,
}

impl TxInfo {
    pub const fn new() -> Self {
        Self {
            retransmission: false,
            payload_state: TxPayloadState::Encoded,
        }
    }
}

impl Default for TxInfo {
    fn default() -> Self {
        Self::new()
    }
}

// The internal representation of a packet in the transport layer.
// There are only two such packets - RX and TX.
//
// This type is only known and used by the `transport` and the `exchange` modules
pub(crate) struct Packet<const N: usize> {
    pub(crate) peer: Address,
    pub(crate) header: PacketHdr,
    pub(crate) buf: PacketBuffer<N>,
    pub(crate) payload_start: usize,
    pub(crate) tx_info: TxInfo,
    /// For a received packet which can still be dropped as if the network had lost it:
    /// the counter state of its session from before it (see `Session::unreceive`)
    pub(crate) rx_undo: Option<RxCtrState>,
}

impl<const N: usize> Packet<N> {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self {
            peer: Address::new(),
            header: PacketHdr::new(),
            buf: PacketBuffer::new(),
            payload_start: 0,
            tx_info: TxInfo::new(),
            rx_undo: None,
        }
    }

    pub(crate) fn init() -> impl Init<Self> {
        init!(Self {
            peer: Address::new(),
            header: PacketHdr::new(),
            buf <- PacketBuffer::init(),
            payload_start: 0,
            tx_info: TxInfo::new(),
            rx_undo: None,
        })
    }

    #[cfg(feature = "defmt")]
    pub fn display<'a>(
        peer: &'a Address,
        header: &'a PacketHdr,
    ) -> impl Display + defmt::Format + 'a {
        PacketInfo(peer, header)
    }

    #[cfg(not(feature = "defmt"))]
    pub fn display<'a>(peer: &'a Address, header: &'a PacketHdr) -> impl Display + 'a {
        PacketInfo(peer, header)
    }

    #[cfg(feature = "defmt")]
    pub fn display_payload<'a>(
        proto: &'a ProtoHdr,
        buf: &'a [u8],
    ) -> impl Display + defmt::Format + 'a {
        DetailedPacketInfo(proto, buf)
    }

    #[cfg(not(feature = "defmt"))]
    pub fn display_payload<'a>(proto: &'a ProtoHdr, buf: &'a [u8]) -> impl Display + 'a {
        DetailedPacketInfo(proto, buf)
    }

    fn fmt(
        f: &mut core::fmt::Formatter<'_>,
        peer: &Address,
        header: &PacketHdr,
    ) -> core::fmt::Result {
        write!(f, "{peer} {header}")?;

        if header.proto.is_decoded() {
            let meta = MessageMeta::from(&header.proto);

            write!(f, "\n      {meta}")?;
        }

        Ok(())
    }

    #[cfg(feature = "defmt")]
    fn format(f: defmt::Formatter<'_>, peer: &Address, header: &PacketHdr) {
        defmt::write!(f, "{} {}", peer, header);

        if header.proto.is_decoded() {
            let meta = MessageMeta::from(&header.proto);

            defmt::write!(f, "\n      {}", meta);
        }
    }

    fn fmt_payload(
        f: &mut core::fmt::Formatter<'_>,
        proto: &ProtoHdr,
        buf: &[u8],
    ) -> core::fmt::Result {
        let meta = MessageMeta::from(proto);

        write!(f, "{meta}")?;

        if meta.is_tlv() {
            write!(
                f,
                "; TLV:\n----------------\n{}\n----------------\n",
                TLVElement::new(buf)
            )?;
        } else {
            write!(
                f,
                "; Payload:\n----------------\n{:02x?}\n----------------\n",
                buf
            )?;
        }

        Ok(())
    }

    #[cfg(feature = "defmt")]
    fn format_payload(f: defmt::Formatter<'_>, proto: &ProtoHdr, buf: &[u8]) {
        let meta = MessageMeta::from(proto);

        defmt::write!(f, "{}", meta);

        if meta.is_tlv() {
            defmt::write!(
                f,
                "; TLV:\n----------------\n{}\n----------------\n",
                TLVElement::new(buf)
            );
        } else {
            defmt::write!(
                f,
                "; Payload:\n----------------\n{}\n----------------\n",
                crate::fmt::Bytes(buf)
            );
        }
    }
}

impl<const N: usize> Display for Packet<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Self::fmt(f, &self.peer, &self.header)
    }
}

#[cfg(feature = "defmt")]
impl<const N: usize> defmt::Format for Packet<N> {
    fn format(&self, f: defmt::Formatter<'_>) {
        Self::format(f, &self.peer, &self.header)
    }
}

struct PacketInfo<'a>(&'a Address, &'a PacketHdr);

impl Display for PacketInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Packet::<0>::fmt(f, self.0, self.1)
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for PacketInfo<'_> {
    fn format(&self, f: defmt::Formatter<'_>) {
        Packet::<0>::format(f, self.0, self.1)
    }
}

struct DetailedPacketInfo<'a>(&'a ProtoHdr, &'a [u8]);

impl Display for DetailedPacketInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Packet::<0>::fmt_payload(f, self.0, self.1)
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for DetailedPacketInfo<'_> {
    fn format(&self, f: defmt::Formatter<'_>) {
        Packet::<0>::format_payload(f, self.0, self.1)
    }
}

// The buffer used inside the pair of RX and TX `Packet` instances.
//
// The payload is allocated inline. With `large-buffers` enabled the inner
// `Vec` is ~1 MiB, so prefer constructing the buffer in place via
// [`PacketBuffer::init`].
// Constructing one by value with `new()` works too, as long as the resulting
// `Matter` is not moved through a small stack.
//
// This type is only known and used by the `transport` and the `exchange` modules
pub(crate) struct PacketBuffer<const N: usize> {
    buffer: crate::utils::storage::Vec<u8, N>,
}

impl<const N: usize> PacketBuffer<N> {
    pub const fn new() -> Self {
        Self {
            buffer: crate::utils::storage::Vec::new(),
        }
    }

    pub fn init() -> impl Init<Self> {
        init!(Self {
            buffer <- crate::utils::storage::Vec::init(),
        })
    }

    pub fn buf_mut(&mut self) -> &mut crate::utils::storage::Vec<u8, N> {
        &mut self.buffer
    }

    pub fn buf_ref(&self) -> &crate::utils::storage::Vec<u8, N> {
        &self.buffer
    }
}

impl<const N: usize> Deref for PacketBuffer<N> {
    type Target = crate::utils::storage::Vec<u8, N>;

    fn deref(&self) -> &Self::Target {
        self.buf_ref()
    }
}

impl<const N: usize> DerefMut for PacketBuffer<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.buf_mut()
    }
}

// Represents the fact that either `Transport` or some `Exchange` instace has an exclusive access to the
// RX or TX packet of the transport layer.
//
// At any point in time, either the `Transport` singleton, or exactly one `Exchange` instance, or nobody
// holds a lock on the RX or TX packet. This is enforced by protecting the packets with an `IfMultiMutex` asynchronous mutex.
//
// This type is only known and used by the `transport` and the `exchange` modules
pub(crate) struct PacketAccess<'a, const N: usize>(IfMultiMutexGuard<'a, Packet<N>>, bool);

impl<const N: usize> PacketAccess<'_, N> {
    pub fn clear_on_drop(&mut self, clear: bool) {
        self.1 = clear;
    }
}

impl<const N: usize> Deref for PacketAccess<'_, N> {
    type Target = Packet<N>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> DerefMut for PacketAccess<'_, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> Drop for PacketAccess<'_, N> {
    fn drop(&mut self) {
        if self.1 {
            self.buf.clear();
        }
    }
}

impl<const N: usize> Display for PacketAccess<'_, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

// Allows other code in `rs-matter` to (ab)use the packet buffers of the transport layer
// in case it needs temporary access to a `&mut [u8]`-shaped memory
//
// Used by the builtin mDNS responder, as well as by the QR code generator
pub struct PacketBufferExternalAccess<'a, const N: usize>(pub(crate) &'a IfMultiMutex<Packet<N>>);

impl<const N: usize> Buffers<[u8]> for PacketBufferExternalAccess<'_, N> {
    type Buffer<'b>
        = ExternalPacketBuffer<'b, N>
    where
        Self: 'b;

    async fn get(&self) -> Option<ExternalPacketBuffer<'_, N>> {
        let mut packet = self.0.lock_if(|packet| packet.buf.is_empty()).await;

        // TODO: Resizing might be a bit expensive with large buffers
        // Resizing to `N` is always safe because the size of `buf` vec is `N`
        unwrap!(packet.buf.resize_default(N));

        Some(ExternalPacketBuffer(packet))
    }

    fn get_immediate(&self) -> Option<Self::Buffer<'_>> {
        self.0
            .try_lock_if(|packet| packet.buf.is_empty())
            .ok()
            .map(|mut packet| {
                // TODO: Resizing might be a bit expensive with large buffers
                // Resizing to `N` is always safe because the size of `buf` vec is `N`
                unwrap!(packet.buf.resize_default(N));

                ExternalPacketBuffer(packet)
            })
    }
}

// Wraps the RX or TX packet of the transport manager in something that looks like a `&mut [u8]` buffer.
pub struct ExternalPacketBuffer<'a, const N: usize>(IfMultiMutexGuard<'a, Packet<N>>);

impl<const N: usize> Deref for ExternalPacketBuffer<'_, N> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0.buf
    }
}

impl<const N: usize> DerefMut for ExternalPacketBuffer<'_, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0.buf
    }
}

impl<const N: usize> Drop for ExternalPacketBuffer<'_, N> {
    fn drop(&mut self) {
        self.0.buf.clear();
    }
}

/// The number of messages sent and received by the transport layer.
#[derive(Default, Copy, Clone, Eq, PartialEq, Debug, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct MessageCounters {
    /// The number of IM messages sent by the transport layer.
    pub im_sent: u32,
    /// The number of IM messages received by the transport layer.
    pub im_received: u32,
}

impl MessageCounters {
    const fn new() -> Self {
        Self {
            im_sent: 0,
            im_received: 0,
        }
    }

    fn record_sent(&mut self, hdr: &ProtoHdr) {
        if hdr.proto_id == PROTO_ID_INTERACTION_MODEL {
            self.im_sent = self.im_sent.saturating_add(1);
        }
    }

    fn record_recv(&mut self, hdr: &ProtoHdr) {
        if hdr.proto_id == PROTO_ID_INTERACTION_MODEL {
            self.im_received = self.im_received.saturating_add(1);
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    use core::num::NonZeroU8;

    use futures_lite::future::block_on;

    use crate::crypto::test_only_crypto;
    use crate::session::ReservedSession;
    use crate::utils::timers::Instant;

    #[test]
    fn test_create_plaintext_session() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let peer = Address::new();

        let session_id = transport
            .with_sessions(|sessions| Transport::create_plaintext_session(sessions, &crypto, peer))
            .unwrap();

        transport.with_sessions(|sessions| {
            let session = sessions.get(session_id).unwrap();

            assert_eq!(session.id, session_id);
            assert!(!session.is_encrypted());
            assert_eq!(session.get_peer_node_id(), None);
            assert_eq!(*session.get_session_mode(), session::SessionMode::PlainText);
        });
    }

    #[test]
    fn test_initiate_plaintext_now_creates_initiator_exchange() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let peer = Address::new();

        let exchange = transport.try_initiate_plaintext(&crypto, peer).unwrap();

        exchange
            .id()
            .with_sessions(exchange.transport(), |sessions| {
                let sess = exchange.id().session(sessions);
                let exch = exchange.id().exch(sess);

                assert!(matches!(exch.role, Role::Initiator(_)));
                assert_eq!(sess.id, exchange.id().session_id());
                Ok(())
            })
            .unwrap();
    }

    /// Evicting a plaintext session removes it without queueing a
    /// `CloseSession`, which may only be sent within a PASE or CASE session.
    #[test]
    fn evicting_a_plaintext_session_sends_nothing() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();

        let session_id = transport
            .with_sessions(|sessions| {
                Transport::create_plaintext_session(sessions, &crypto, Address::new())
            })
            .unwrap();

        // Eviction only takes sessions last used before the current tick.
        let created = Instant::now();
        while Instant::now() <= created {
            core::hint::spin_loop();
        }

        block_on(transport.evict_some_session(&crypto)).unwrap();

        transport.with_sessions(|sessions| assert!(sessions.get(session_id).is_none()));
        assert!(block_on(transport.get_if_tx(|_| true)).buf.is_empty());
    }

    /// The `CloseSession` for a session closed over a dropped exchange that
    /// still retransmits is encoded right away, as the session is gone by the
    /// time the TX loop gets to the packet.
    #[test]
    fn close_session_over_a_dropped_exchange_is_encoded() {
        let host = TestHost(Transport::new(None));
        let runner = TransportRunner::new(&host, test_only_crypto());

        let mut session = ReservedSession::reserve_now(&host.0, test_only_crypto()).unwrap();
        session
            .update(
                1,
                2,
                1,
                1,
                Address::new(),
                SessionMode::Case {
                    fab_idx: NonZeroU8::new(1).unwrap(),
                    cat_ids: Default::default(),
                },
                None,
                None,
                None,
                None,
            )
            .unwrap();
        session.complete();

        host.0.with_sessions(|sessions| {
            let sess = sessions.iter_mut().next().unwrap();
            let index = sess
                .add_exch(1, Role::Initiator(Default::default()))
                .unwrap();
            let exch = sess.exchanges[index].as_mut().unwrap();

            exch.mrp.retrans = Some(mrp::RetransEntry::new(None, Some(1)));
            exch.role.set_dropped_state();
        });

        let mut tx = block_on(host.0.get_if_tx(|packet| packet.buf.is_empty()));
        runner.handle_dropped_exchange(&mut tx).unwrap();

        host.0
            .with_sessions(|sessions| assert!(sessions.iter().next().is_none()));
        assert!(!tx.buf.is_empty());
        assert!(!matches!(
            tx.tx_info.payload_state,
            TxPayloadState::NotEncoded { .. }
        ));
    }

    /// Encode an unencrypted message from the ephemeral node ID `src`, as a peer sends it.
    fn plain_rx_packet(src: u64, ctr: u32, proto_id: u16, opcode: u8) -> Packet<256> {
        plain_rx_packet_with(src, ctr, proto_id, opcode, false, None)
    }

    /// As `plain_rx_packet`, a reliable one if `reliable`, and carrying `ack`.
    fn plain_rx_packet_with(
        src: u64,
        ctr: u32,
        proto_id: u16,
        opcode: u8,
        reliable: bool,
        ack: Option<u32>,
    ) -> Packet<256> {
        let mut buf = [0; 256];
        let mut wb = WriteBuf::new_with(&mut buf, PacketHdr::HDR_RESERVE, PacketHdr::HDR_RESERVE);
        unwrap!(wb.append(&[0x15, 0x18]));

        let mut hdr = PacketHdr::new();
        hdr.plain.ctr = ctr;
        hdr.plain.set_src_nodeid(Some(src));
        hdr.proto.exch_id = 1;
        hdr.proto.proto_id = proto_id;
        hdr.proto.proto_opcode = opcode;
        hdr.proto.set_initiator();
        if reliable {
            hdr.proto.set_reliable();
        }
        hdr.proto.set_ack(ack);
        unwrap!(hdr.encode(test_only_crypto(), None, src, &mut wb));

        let mut packet = Packet::new();
        unwrap!(packet.buf.extend_from_slice(wb.as_slice()));

        packet
    }

    /// An unencrypted message of a protocol other than Secure Channel is dropped, also
    /// on the unsecured session that a `PBKDFParamRequest` opened.
    #[test]
    fn unencrypted_non_secure_channel_message_is_dropped() {
        const SRC: u64 = 0x1234_5678;

        let host = TestHost(Transport::new(None));
        let runner = TransportRunner::new(&host, test_only_crypto());

        let mut packet = plain_rx_packet(
            SRC,
            1,
            PROTO_ID_SECURE_CHANNEL,
            OpCode::PBKDFParamRequest as u8,
        );
        assert!(runner.decode_packet(&mut packet).is_ok());

        let mut packet = plain_rx_packet(SRC, 2, PROTO_ID_INTERACTION_MODEL, 2);
        assert!(matches!(
            runner.decode_packet(&mut packet),
            Err(RxError::NotEncrypted)
        ));

        // Secure Channel messages on the same session are still accepted
        let mut packet = plain_rx_packet(SRC, 3, PROTO_ID_SECURE_CHANNEL, OpCode::PASEPake1 as u8);
        assert!(runner.decode_packet(&mut packet).is_ok());
    }

    /// A reliable message over UDP which opens an exchange is dropped at once when no
    /// handler waits to accept it, without an ACK, and its retransmission is received as
    /// a new message.
    #[test]
    fn new_exchange_without_an_acceptor_is_dropped_for_a_retransmission() {
        const SRC: u64 = 0x1234_5678;

        let host = TestHost(Transport::new(None));
        let runner = TransportRunner::new(&host, test_only_crypto());

        let request = || {
            plain_rx_packet_with(
                SRC,
                1,
                PROTO_ID_SECURE_CHANNEL,
                OpCode::PBKDFParamRequest as u8,
                true,
                None,
            )
        };

        let acceptor = Acceptor::new(&host.0);

        let mut packet = request();
        assert!(runner.decode_packet(&mut packet).unwrap());
        assert!(!runner.handle_unclaimed_rx_packet(&mut packet));
        assert!(!packet.buf.is_empty());

        drop(acceptor);

        assert!(runner.handle_unclaimed_rx_packet(&mut packet));
        assert!(packet.buf.is_empty());

        // No exchange is left to send an ACK
        host.0.with_sessions(|sessions| {
            assert!(sessions
                .iter()
                .all(|sess| sess.exchanges.iter().all(Option::is_none)))
        });

        let mut packet = request();
        assert!(runner.decode_packet(&mut packet).unwrap());
    }

    /// A reliable message over UDP which its exchange does not take in time is dropped,
    /// and its retransmission is received as a new message. Not once it was acknowledged.
    #[test]
    fn message_not_taken_by_its_exchange_is_dropped_after_a_while() {
        const SRC: u64 = 0x1234_5678;

        let host = TestHost(Transport::new(None));
        let runner = TransportRunner::new(&host, test_only_crypto());

        let mut packet = plain_rx_packet_with(
            SRC,
            1,
            PROTO_ID_SECURE_CHANNEL,
            OpCode::PBKDFParamRequest as u8,
            true,
            None,
        );
        assert!(runner.decode_packet(&mut packet).unwrap());

        // Accepted and answered reliably as our message 100, with the ACK piggybacked
        let with_exchange = |f: &mut dyn FnMut(&mut ExchangeState)| {
            host.0.with_sessions(|sessions| {
                let sess = sessions.iter_mut().next().unwrap();
                f(sess.exchanges.iter_mut().flatten().next().unwrap())
            })
        };
        with_exchange(&mut |exch| {
            exch.role = Role::Responder(ResponderState::Owned);
            exch.mrp.ack.as_mut().unwrap().acknowledged = true;
            exch.mrp.retrans = Some(mrp::RetransEntry::new(None, Some(100)));
            exch.mrp.received_at = None;
        });

        let pake1 = |ctr| {
            plain_rx_packet_with(
                SRC,
                ctr,
                PROTO_ID_SECURE_CHANNEL,
                OpCode::PASEPake1 as u8,
                true,
                Some(100),
            )
        };

        let mut packet = pake1(2);
        assert!(!runner.decode_packet(&mut packet).unwrap());

        let received = Instant::now();
        assert!(!runner.handle_unclaimed_rx_packet(&mut packet));

        std::thread::sleep(std::time::Duration::from_millis(RX_DROP_TIMEOUT_MS + 10));

        assert!(runner.handle_unclaimed_rx_packet(&mut packet));
        assert!(packet.buf.is_empty());
        // Our message stays acknowledged
        with_exchange(&mut |exch| {
            assert!(exch.mrp.retrans.is_none());
            assert!(exch.mrp.ack.is_none());
        });

        let mut packet = pake1(2);
        assert!(!runner.decode_packet(&mut packet).unwrap());
        with_exchange(&mut |exch| assert_eq!(exch.mrp.ack.as_ref().unwrap().msg_ctr, 2));

        // Acknowledged before it timed out
        with_exchange(&mut |exch| {
            exch.mrp.ack.as_mut().unwrap().acknowledged = true;
            exch.mrp.received_at = Some(received);
        });

        assert!(!runner.handle_unclaimed_rx_packet(&mut packet));
        assert!(!packet.buf.is_empty());
        assert!(packet.rx_undo.is_none());
    }

    /// A message over TCP is never dropped, as nothing would retransmit it.
    #[test]
    fn message_over_tcp_is_not_dropped() {
        let host = TestHost(Transport::new(None));
        let runner = TransportRunner::new(&host, test_only_crypto());

        let mut packet = plain_rx_packet_with(
            0x1234_5678,
            1,
            PROTO_ID_SECURE_CHANNEL,
            OpCode::PBKDFParamRequest as u8,
            true,
            None,
        );
        packet.peer = Address::Tcp(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5540));

        assert!(runner.decode_packet(&mut packet).unwrap());
        assert!(packet.rx_undo.is_none());
        assert!(!runner.handle_unclaimed_rx_packet(&mut packet));
        assert!(!packet.buf.is_empty());
    }

    /// A node with nothing but its transport.
    struct TestHost(Transport);

    impl TransportHost for TestHost {
        fn transport(&self) -> &Transport {
            &self.0
        }

        fn with_fabrics(&self, _f: &mut dyn FnMut(&mut Sessions, &fabric::Fabrics)) {
            unimplemented!()
        }

        fn mdns_services(
            &self,
            _f: &mut dyn FnMut(network::MatterLocalService) -> Result<(), NetworkError>,
        ) -> Result<(), NetworkError> {
            unimplemented!()
        }

        fn dev_det(&self) -> &basic_info::BasicInfoConfig<'_> {
            unimplemented!()
        }

        fn port(&self) -> u16 {
            unimplemented!()
        }

        fn icd_advertisement(&self) -> Option<icd::IcdAdvertisement> {
            unimplemented!()
        }

        #[cfg(feature = "groups")]
        fn groupcast_testing(&self) -> &groupcast::TestingBridge {
            unimplemented!()
        }
    }

    #[test]
    fn closed_tcp_peer_evicts_session_and_closes_active_exchange() {
        use core::net::{Ipv4Addr, SocketAddr};
        use core::pin::pin;

        use crate::basic_info::BasicInfoConfig;
        use crate::fabric::Fabrics;
        use crate::network::{Address, MatterLocalService, NetworkReceive, NoNetwork};
        use crate::utils::futures::{block_on, select, Either};
        use crate::utils::sync::Notification;
        use crate::utils::timers::{with_timeout, Duration, Timer};

        struct DummyHost {
            transport: Transport,
            dev_det: BasicInfoConfig<'static>,
            #[cfg(feature = "groups")]
            groupcast_testing: crate::groupcast::TestingBridge,
        }

        impl crate::host::TransportHost for DummyHost {
            fn transport(&self) -> &Transport {
                &self.transport
            }

            fn with_fabrics(&self, f: &mut dyn FnMut(&mut session::Sessions, &Fabrics)) {
                let fabrics = Fabrics::new();
                self.transport.with_sessions(|s| f(s, &fabrics));
            }

            fn mdns_services(
                &self,
                _f: &mut dyn FnMut(MatterLocalService) -> Result<(), NetworkError>,
            ) -> Result<(), NetworkError> {
                Ok(())
            }

            fn dev_det(&self) -> &BasicInfoConfig<'static> {
                &self.dev_det
            }

            fn port(&self) -> u16 {
                5540
            }

            fn icd_advertisement(&self) -> Option<crate::icd::IcdAdvertisement> {
                None
            }

            #[cfg(feature = "groups")]
            fn groupcast_testing(&self) -> &crate::groupcast::TestingBridge {
                &self.groupcast_testing
            }
        }

        struct ClosingRecv<'a> {
            closed: &'a Notification,
            addr: Address,
            emitted: bool,
        }

        impl NetworkReceive for ClosingRecv<'_> {
            async fn wait_available(&mut self) -> Result<(), NetworkError> {
                core::future::pending().await
            }

            async fn recv_from(
                &mut self,
                _buffer: &mut [u8],
            ) -> Result<(usize, Address), NetworkError> {
                core::future::pending().await
            }

            async fn wait_available_or_closed(&mut self) -> Result<Option<Address>, NetworkError> {
                if self.emitted {
                    core::future::pending().await
                } else {
                    self.closed.wait().await;
                    self.emitted = true;
                    Ok(Some(self.addr))
                }
            }
        }

        let host = DummyHost {
            transport: Transport::new(None),
            dev_det: BasicInfoConfig::new(),
            #[cfg(feature = "groups")]
            groupcast_testing: crate::groupcast::TestingBridge::new(),
        };
        let crypto = test_only_crypto();
        let peer = Address::Tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, 4242)));
        let mut exchange = host
            .transport
            .try_initiate_plaintext(&crypto, peer)
            .unwrap();
        let sess_id = exchange.id().session_id();

        let closed = Notification::new();
        let mut runner = TransportRunner::new(&host, crypto);
        let recv = ClosingRecv {
            closed: &closed,
            addr: peer,
            emitted: false,
        };

        block_on(async {
            let run_fut = pin!(runner.run(NoNetwork, recv, NoNetwork));
            let test_fut = pin!(async {
                let trigger = async {
                    Timer::after(Duration::from_millis(10)).await;
                    closed.notify();
                };
                let recv_fut = exchange.recv();

                let (_, res) = crate::utils::futures::join(
                    trigger,
                    with_timeout(Duration::from_secs(2), recv_fut),
                )
                .await;

                let Err(err) = res.expect("exchange must close immediately, not wait 30s") else {
                    panic!("expected exchange recv to fail with NoSession");
                };
                assert_eq!(err.code(), TransportErrorCode::NoSession);
                assert!(host.transport.with_sessions(|s| s.get(sess_id).is_none()));
            });

            match select(run_fut, test_fut).await {
                Either::First(r) => panic!("runner exited unexpectedly: {:?}", r),
                Either::Second(()) => {}
            }
        });
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod resolve_tests {
    use crate::Transport;
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

    use futures_lite::future::{block_on, yield_now, zip};

    use crate::error::TransportErrorCode;
    use crate::network::mdns::{DottedName, MdnsRemoteService, MAX_RESOLVE_CANDIDATES};
    use crate::network::MatterRemoteService;
    use crate::utils::storage::String;
    use crate::utils::timers::{with_timeout, Duration, Timer};
    use crate::MdnsResponder;

    fn op_service() -> MatterRemoteService {
        MatterRemoteService::Operational {
            compressed_fabric_id: 0x1122,
            node_id: 0x3344,
        }
    }

    /// A resolver and the responder rendezvous on the single in-flight slot: the
    /// responder picks up the request and deposits an answer, which the resolver
    /// returns as the resolved `Address`.
    #[test]
    fn resolve_rendezvous_delivers_answer() {
        let transport = Transport::new(None);
        let service = op_service();

        let responder = transport.mdns_responder();

        let resolved = block_on(async {
            let resolver = transport.resolve(service.clone(), 5_000);

            let responder = async {
                let picked = responder.wait_resolve_request().await;
                assert_eq!(picked, service);

                let mut name = String::<128>::new();
                service.instance_name(&mut name);

                let answer = MdnsRemoteService {
                    instance_name: DottedName(name.as_str()),
                    port: Some(1234),
                    addrs: [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))].into_iter(),
                    txt: [
                        ("SII", "300"),
                        ("SAI", "4000"),
                        ("SAT", "5000"),
                        ("ICD", "1"),
                    ]
                    .into_iter(),
                    scope_id: 0,
                };

                transport.try_deposit_mdns_resolve(&answer, &[]);
            };

            let (node, ()) = zip(resolver, responder).await;
            node
        })
        .unwrap();

        assert_eq!(
            resolved.addr(),
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                1234
            ))
        );
        // The peer's MRP/session params are carried out of the resolve TXT.
        assert_eq!(resolved.sii, Some(300));
        assert_eq!(resolved.sai, Some(4000));
        assert_eq!(resolved.sat, Some(5000));
        assert!(resolved.long_idle);
    }

    /// An answer carrying several addresses yields all of them, ranked best
    /// first, so the CASE initiator has alternatives to fall back to when the
    /// top-ranked one turns out to be unreachable.
    #[test]
    fn resolve_keeps_all_addresses_ranked() {
        let transport = Transport::new(None);
        let service = op_service();

        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let gua = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
        let ipv4 = Ipv4Addr::new(10, 0, 0, 5);

        let responder = transport.mdns_responder();

        let resolved = block_on(async {
            let resolver = transport.resolve(service.clone(), 5_000);

            let responder = async {
                responder.wait_resolve_request().await;

                let mut name = String::<128>::new();
                service.instance_name(&mut name);

                // Deposited worst-first and in packet order.
                let answer = MdnsRemoteService {
                    instance_name: DottedName(name.as_str()),
                    port: Some(1234),
                    addrs: [IpAddr::V4(ipv4), IpAddr::V6(gua), IpAddr::V6(link_local)].into_iter(),
                    txt: core::iter::empty::<(&str, &str)>(),
                    scope_id: 7,
                };

                transport.try_deposit_mdns_resolve(&answer, &[]);
            };

            let (node, ()) = zip(resolver, responder).await;
            node
        })
        .unwrap();

        // Truncated to whatever `MAX_RESOLVE_CANDIDATES` is configured to, so
        // this holds for every `max-resolve-candidates-*` feature.
        let expected = [
            // Only the link-local candidate carries the scope id.
            SocketAddr::V6(SocketAddrV6::new(link_local, 1234, 0, 7)),
            SocketAddr::new(IpAddr::V6(gua), 1234),
            SocketAddr::new(IpAddr::V4(ipv4), 1234),
        ];

        assert_eq!(
            resolved.addrs.as_slice(),
            &expected[..expected.len().min(MAX_RESOLVE_CANDIDATES)]
        );
    }

    /// A backend that surfaces one address per callback (zeroconf, Avahi) still
    /// accumulates candidates: successive deposits against the same in-flight
    /// target merge into the ranked list instead of replacing it, and TXT-less
    /// deposits do not clobber session params already resolved.
    #[test]
    fn resolve_merges_successive_single_address_deposits() {
        let transport = Transport::new(None);
        let service = op_service();

        let gua = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

        let responder = transport.mdns_responder();

        let resolved = block_on(async {
            let resolver = transport.resolve(service.clone(), 5_000);

            let responder = async {
                responder.wait_resolve_request().await;

                let mut name = String::<128>::new();
                service.instance_name(&mut name);

                // First callback: the routable address, carrying the TXT. Both
                // deposits run back-to-back without an await in between, so they
                // land before the resolver is polled again.
                transport.try_deposit_mdns_resolve(
                    &MdnsRemoteService {
                        instance_name: DottedName(name.as_str()),
                        port: Some(1234),
                        addrs: core::iter::once(IpAddr::V6(gua)),
                        txt: [("SII", "300")].into_iter(),
                        scope_id: 0,
                    },
                    &[],
                );

                // Second callback: the link-local address, no TXT.
                transport.try_deposit_mdns_resolve(
                    &MdnsRemoteService {
                        instance_name: DottedName(name.as_str()),
                        port: Some(1234),
                        addrs: core::iter::once(IpAddr::V6(link_local)),
                        txt: core::iter::empty::<(&str, &str)>(),
                        scope_id: 7,
                    },
                    &[],
                );
            };

            let (node, ()) = zip(resolver, responder).await;
            node
        })
        .unwrap();

        let expected = [
            SocketAddr::V6(SocketAddrV6::new(link_local, 1234, 0, 7)),
            SocketAddr::new(IpAddr::V6(gua), 1234),
        ];

        assert_eq!(
            resolved.addrs.as_slice(),
            &expected[..expected.len().min(MAX_RESOLVE_CANDIDATES)]
        );
        // The TXT-less second deposit did not clobber the first one's params.
        assert_eq!(resolved.sii, Some(300));
    }

    /// Without an answer, a resolve times out and releases the slot (drop-clean),
    /// so a subsequent resolve also simply times out rather than hanging.
    #[test]
    fn resolve_times_out_and_releases_slot() {
        let transport = Transport::new(None);
        let _responder = transport.mdns_responder();

        let err = block_on(transport.resolve(op_service(), 50)).unwrap_err();
        assert!(matches!(err.code(), TransportErrorCode::NotFound));

        let err = block_on(transport.resolve(op_service(), 50)).unwrap_err();
        assert!(matches!(err.code(), TransportErrorCode::NotFound));
    }

    /// Depositing an answer with no in-flight request is a no-op (does not strand
    /// a phantom answer): a later resolve still times out.
    #[test]
    fn deposit_without_request_is_noop() {
        let transport = Transport::new(None);
        let _responder = transport.mdns_responder();

        let mut name = String::<128>::new();
        op_service().instance_name(&mut name);
        let answer = MdnsRemoteService {
            instance_name: DottedName(name.as_str()),
            port: Some(1234),
            addrs: [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))].into_iter(),
            txt: core::iter::empty::<(&str, &str)>(),
            scope_id: 0,
        };
        transport.try_deposit_mdns_resolve(&answer, &[]);

        let err = block_on(transport.resolve(op_service(), 50)).unwrap_err();
        assert!(matches!(err.code(), TransportErrorCode::NotFound));
    }
    /// Answer the request `responder` takes for `service`.
    async fn answer(
        transport: &Transport,
        responder: &MdnsResponder<'_>,
        service: &MatterRemoteService,
    ) {
        assert_eq!(&responder.wait_resolve_request().await, service);

        deposit(transport, service);
    }

    /// Deposit an answer for `service`.
    fn deposit(transport: &Transport, service: &MatterRemoteService) {
        let mut name = String::<128>::new();
        service.instance_name(&mut name);

        transport.try_deposit_mdns_resolve(
            &MdnsRemoteService {
                instance_name: DottedName(name.as_str()),
                port: Some(1234),
                addrs: [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))].into_iter(),
                txt: core::iter::empty::<(&str, &str)>(),
                scope_id: 0,
            },
            &[],
        );
    }

    /// A resolve placed before any responder is registered waits for one, and
    /// its timeout only starts then.
    #[test]
    fn resolve_waits_for_a_responder() {
        let transport = Transport::new(None);
        let service = op_service();

        block_on(async {
            let resolver = transport.resolve(service.clone(), 50);

            let responder = async {
                // Longer than the resolve timeout.
                Timer::after(Duration::from_millis(100)).await;

                let responder = transport.mdns_responder();
                answer(&transport, &responder, &service).await;
            };

            let (node, ()) = zip(resolver, responder).await;
            node
        })
        .unwrap();
    }

    /// A request in flight with a responder that goes away (e.g. restarted on a
    /// network change) is handed back, and the next responder serves it.
    #[test]
    fn dropped_responder_hands_back_the_request() {
        let transport = Transport::new(None);
        let service = op_service();

        block_on(async {
            let resolver = transport.resolve(service.clone(), 5_000);

            let responders = async {
                let responder = transport.mdns_responder();
                assert_eq!(responder.wait_resolve_request().await, service);
                drop(responder);

                let responder = transport.mdns_responder();
                answer(&transport, &responder, &service).await;
            };

            let (node, ()) = zip(resolver, responders).await;
            node
        })
        .unwrap();
    }

    /// A responder already waiting when the request is placed is woken by it,
    /// and not only when something else wakes the task (here: the resolve
    /// timing out, too late for a query that takes a while).
    #[test]
    fn resolve_wakes_the_waiting_responder() {
        let transport = Transport::new(None);
        let service = op_service();

        let responder = transport.mdns_responder();

        block_on(async {
            // Polled first, so it waits before the request is placed.
            let responder = async {
                assert_eq!(responder.wait_resolve_request().await, service);

                // The query.
                Timer::after(Duration::from_millis(10)).await;

                deposit(&transport, &service);
            };

            let resolver = transport.resolve(service.clone(), 1_000);

            let ((), node) = zip(responder, resolver).await;
            node
        })
        .unwrap();
    }

    /// A resolver waiting for the slot is woken when the resolve before it gets
    /// its answer.
    #[test]
    fn answered_resolve_wakes_the_next_resolver() {
        let transport = Transport::new(None);
        let service = op_service();

        let responder = transport.mdns_responder();

        let (first, second) = block_on(with_timeout(Duration::from_secs(1), async {
            // Polled first, but places its request after the other resolver.
            let second = async {
                yield_now().await;

                transport.resolve(service.clone(), 5_000).await
            };

            let first = transport.resolve(service.clone(), 5_000);

            let responder = async {
                answer(&transport, &responder, &service).await;
                answer(&transport, &responder, &service).await;
            };

            let ((second, first), ()) = zip(zip(second, first), responder).await;
            (first, second)
        }))
        .unwrap();

        first.unwrap();
        second.unwrap();
    }

    /// Dropping the last responder wakes a waiter for there being none.
    #[test]
    fn dropping_the_last_responder_wakes_its_waiter() {
        use core::future::Future;
        use core::pin::pin;
        use core::task::{Context, Poll};

        use std::sync::{Arc, Mutex};
        use std::task::Wake;

        struct Woken(Mutex<bool>);

        impl Wake for Woken {
            fn wake(self: Arc<Self>) {
                *self.0.lock().unwrap() = true;
            }
        }

        let transport = Transport::new(None);
        let responder = transport.mdns_responder();

        let woken = Arc::new(Woken(Mutex::new(false)));
        let waker = woken.clone().into();
        let mut cx = Context::from_waker(&waker);

        let mut none = pin!(transport.wait_mdns_responder(false));
        assert!(none.as_mut().poll(&mut cx).is_pending());

        drop(responder);

        assert!(*woken.0.lock().unwrap());
        assert_eq!(none.as_mut().poll(&mut cx), Poll::Ready(()));
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod browse_tests {
    use crate::Transport;
    use core::net::{IpAddr, Ipv4Addr};

    use futures_lite::future::{block_on, zip};

    use crate::network::mdns::{
        CommissionableFilter, DottedName, MdnsBrowseMatch, MdnsBrowseQuery, MdnsRemoteService,
    };
    use crate::utils::storage::Vec;
    use crate::utils::timers::{Duration, Timer};

    /// Without a responder, a browse finds nothing and frees the slot for the next.
    #[test]
    fn browse_without_a_responder_finds_nothing() {
        let transport = Transport::new(None);
        let query = MdnsBrowseQuery::Commissionable(CommissionableFilter::default());

        for _ in 0..2 {
            let mut found = 0;
            block_on(transport.browse(&query, 20, |_| found += 1)).unwrap();
            assert_eq!(found, 0);
        }
    }

    /// A discovered service, as the tests deposit it.
    type Answer<'a> = MdnsRemoteService<
        DottedName<'a>,
        core::array::IntoIter<IpAddr, 1>,
        core::iter::Copied<core::slice::Iter<'a, (&'a str, &'a str)>>,
    >;

    /// An answer for `instance` with one address and the given TXT records.
    fn answer<'a>(instance: &'a str, txt: &'a [(&'a str, &'a str)]) -> Answer<'a> {
        MdnsRemoteService {
            instance_name: DottedName(instance),
            port: Some(5540),
            addrs: [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))].into_iter(),
            txt: txt.iter().copied(),
            scope_id: 0,
        }
    }

    /// Browse `query` against a responder that, for each of `windows` requests,
    /// deposits `instances` (in the given order) with `txt`.
    fn browse(
        query: MdnsBrowseQuery,
        instances: &[&str],
        txt: &[(&str, &str)],
        windows: usize,
    ) -> Vec<MdnsBrowseMatch, 16> {
        let transport = Transport::new(None);
        let responder = transport.mdns_responder();
        let mut found = Vec::new();

        block_on(async {
            let browser = transport.browse(&query, 20, |id| {
                found.push(id).unwrap();
            });

            let responder = async {
                for _ in 0..windows {
                    assert_eq!(responder.wait_browse_request().await, query);

                    for instance in instances {
                        transport.try_deposit_mdns_browse(&answer(instance, txt));
                    }
                }
            };

            let (result, ()) = zip(browser, responder).await;
            result
        })
        .unwrap();

        found
    }

    /// A browse in flight with a responder that goes away is handed back, with
    /// what it found so far, and the next responder carries on with it.
    #[test]
    fn dropped_responder_hands_back_the_browse() {
        let transport = Transport::new(None);
        let query = MdnsBrowseQuery::Operational {
            compressed_fabric_id: Some(0xAA),
        };
        let mut found = Vec::<_, 16>::new();

        block_on(async {
            let browser = transport.browse(&query, 20, |id| {
                found.push(id).unwrap();
            });

            let responders = async {
                for instance in [
                    "00000000000000AA-0000000000000002._matter._tcp.local",
                    "00000000000000AA-0000000000000001._matter._tcp.local",
                ] {
                    let responder = transport.mdns_responder();
                    assert_eq!(responder.wait_browse_request().await, query);

                    transport.try_deposit_mdns_browse(&answer(instance, &[]));
                }
            };

            let (result, ()) = zip(browser, responders).await;
            result
        })
        .unwrap();

        assert_eq!(found.as_slice(), &[node(0xAA, 1), node(0xAA, 2)]);
    }

    /// A responder already waiting when the request is placed is woken by it,
    /// and not only when something else wakes the task (here: the window
    /// closing, too late for a query that takes a while).
    #[test]
    fn browse_wakes_the_waiting_responder() {
        let transport = Transport::new(None);
        let query = MdnsBrowseQuery::Operational {
            compressed_fabric_id: Some(0xAA),
        };
        let responder = transport.mdns_responder();
        let mut found = Vec::<_, 16>::new();

        block_on(async {
            // Polled first, so it waits before the request is placed.
            let responder = async {
                assert_eq!(responder.wait_browse_request().await, query);

                // The query.
                Timer::after(Duration::from_millis(10)).await;

                transport.try_deposit_mdns_browse(&answer(
                    "00000000000000AA-0000000000000001._matter._tcp.local",
                    &[],
                ));
            };

            let browser = transport.browse(&query, 100, |id| {
                found.push(id).unwrap();
            });

            let ((), result) = zip(responder, browser).await;
            result
        })
        .unwrap();

        assert_eq!(found.as_slice(), &[node(0xAA, 1)]);
    }

    /// Operational node `node_id` of fabric `fabric`, as a browse finds it.
    fn node(fabric: u64, node_id: u64) -> MdnsBrowseMatch {
        MdnsBrowseMatch::Operational {
            compressed_fabric_id: fabric,
            node_id,
        }
    }

    /// Commissionable node `id`, as a browse finds it.
    fn commissionable(id: u64) -> MdnsBrowseMatch {
        MdnsBrowseMatch::Commissionable { id }
    }

    /// All the nodes of a fabric are listed in order, across windows; other
    /// fabrics' nodes and repeated answers are not.
    #[test]
    fn browse_lists_the_operational_nodes_of_a_fabric_in_order() {
        let instances = [
            "00000000000000AA-0000000000000009._matter._tcp.local",
            "00000000000000AA-0000000000000003._matter._tcp.local",
            "00000000000000BB-0000000000000001._matter._tcp.local",
            "00000000000000AA-0000000000000007._matter._tcp.local",
            "00000000000000AA-0000000000000001._matter._tcp.local",
            "00000000000000AA-0000000000000003._matter._tcp.local",
            "00000000000000AA-0000000000000008._matter._tcp.local",
            "00000000000000AA-0000000000000002._matter._tcp.local",
            "00000000000000AA-0000000000000005._matter._tcp.local",
            "00000000000000AA-0000000000000004._matter._tcp.local",
        ];

        let found = browse(
            MdnsBrowseQuery::Operational {
                compressed_fabric_id: Some(0xAA),
            },
            &instances,
            &[],
            2,
        );

        assert_eq!(
            found.as_slice(),
            &[1, 2, 3, 4, 5, 7, 8, 9].map(|node_id| node(0xAA, node_id))
        );
    }

    /// Without a fabric, the nodes of every fabric are listed, by fabric then
    /// node ID, across windows that end inside a fabric.
    #[test]
    fn browse_lists_the_operational_nodes_of_every_fabric_in_order() {
        let instances = [
            "00000000000000BB-0000000000000003._matter._tcp.local",
            "00000000000000AA-0000000000000005._matter._tcp.local",
            "00000000000000BB-0000000000000001._matter._tcp.local",
            "00000000000000AA-0000000000000002._matter._tcp.local",
            "00000000000000AA-0000000000000004._matter._tcp.local",
            "00000000000000BB-0000000000000001._matter._tcp.local",
            "00000000000000AA-0000000000000001._matter._tcp.local",
            "00000000000000AA-0000000000000003._matter._tcp.local",
            "0000000000001111._matterc._udp.local",
        ];

        let found = browse(
            MdnsBrowseQuery::Operational {
                compressed_fabric_id: None,
            },
            &instances,
            &[],
            2,
        );

        assert_eq!(
            found.as_slice(),
            &[
                node(0xAA, 1),
                node(0xAA, 2),
                node(0xAA, 3),
                node(0xAA, 4),
                node(0xAA, 5),
                node(0xBB, 1),
                node(0xBB, 3),
            ]
        );
    }

    /// A full window is followed by another, which ends the listing when empty.
    #[test]
    fn browse_ends_after_a_short_window() {
        let instances = [
            "00000000000000AA-0000000000000001._matter._tcp.local",
            "00000000000000AA-0000000000000002._matter._tcp.local",
            "00000000000000AA-0000000000000003._matter._tcp.local",
            "00000000000000AA-0000000000000004._matter._tcp.local",
            "00000000000000AA-0000000000000005._matter._tcp.local",
            "00000000000000AA-0000000000000006._matter._tcp.local",
        ];

        let found = browse(
            MdnsBrowseQuery::Operational {
                compressed_fabric_id: Some(0xAA),
            },
            &instances,
            &[],
            2,
        );

        assert_eq!(
            found.as_slice(),
            &[1, 2, 3, 4, 5, 6].map(|node_id| node(0xAA, node_id))
        );
    }

    /// Commissionable nodes are listed only if they match the filter.
    #[test]
    fn browse_applies_the_commissionable_filter() {
        let query = MdnsBrowseQuery::Commissionable(CommissionableFilter {
            vendor_id: Some(0xFFF1),
            ..Default::default()
        });

        let matching = browse(
            query.clone(),
            &[
                "0000000000002222._matterc._udp.local",
                "0000000000001111._matterc._udp.local",
            ],
            &[("D", "2650"), ("VP", "65521+42"), ("CM", "1")],
            1,
        );
        assert_eq!(
            matching.as_slice(),
            &[commissionable(0x1111), commissionable(0x2222)]
        );

        let other_vendor = browse(
            query,
            &["0000000000003333._matterc._udp.local"],
            &[("D", "2650"), ("VP", "9999+1"), ("CM", "1")],
            1,
        );
        assert!(other_vendor.is_empty());
    }
}
