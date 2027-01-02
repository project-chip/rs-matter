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

use core::fmt;
use core::num::NonZeroU8;

use cfg_if::cfg_if;

use rand_core::Rng;

use crate::crypto::{
    canon, CanonAeadKey, CanonAeadKeyRef, CanonPkcSharedSecret, CanonPkcSharedSecretRef, Crypto,
    CryptoError, CryptoSensitive, Kdf,
};
use crate::dm::NodeId;
#[cfg(feature = "groups")]
use crate::error::PacketErrorCode;
use crate::error::{PacketError, RxError, TransportError, TransportErrorCode};
use crate::exchange::ExchangeId;
#[cfg(feature = "groups")]
use crate::fabric::Fabrics;
#[cfg(feature = "groups")]
use crate::group_keys::KeySet;
use crate::mrp::{self, ReliableMessage};
#[cfg(feature = "groups")]
use crate::persist::{
    KvBlobStore, KvBlobStoreAccess, Persist, PersistError, PersistErrorCode, GROUP_DATA_COUNTER_KEY,
};
use crate::sc::{SessionParameters, DEFAULT_MAX_TCP_MESSAGE_SIZE};
use crate::utils::init::{init, Init, IntoFallibleInit};
use crate::utils::storage::{ParseBuf, Vec, WriteBuf};
use crate::utils::timers::{Duration, Instant};
use crate::{Transport, MAX_TX_PAYLOAD_SIZE, MAX_TX_UDP_PAYLOAD_SIZE};

pub use rs_matter_node_core::session::*;

#[cfg(feature = "groups")]
use super::dedup::GroupCtrStore;
use super::dedup::RxCtrState;
use super::exchange::{ExchangeState, MessageMeta, ResponderState, Role};
use super::mrp::mrp_log;
use super::network::Address;
use super::packet::PacketHdr;
use super::plain_hdr::PlainHdr;
#[cfg(feature = "groups")]
use super::privacy;
use super::proto_hdr::ProtoHdr;
#[cfg(feature = "groups")]
use super::Packet;

/// Receive timeout for a TCP-backed session.
///
/// TCP handles its own retransmission, so there is no MRP ladder to derive from;
/// this is a flat upper bound on how long the peer may take to answer. The CHIP
/// SDK uses the same 30 seconds for `GetAckTimeout` / `GetMessageReceiptTimeout`
/// on TCP sessions.
const TCP_RX_TIMEOUT_MS: u64 = 30_000;

/// Receive timeout for a BTP (BLE) session.
///
/// BTP runs its own acknowledgement scheme underneath, so the MRP ladder does not
/// describe it, and that scheme already notices a dead link. So, as for TCP,
/// this is a flat upper bound on how long the peer may take to answer: a
/// commissionee answers `ConnectNetwork` only once it has tried to join, and the
/// spec allows a commissioning step at least 30 seconds.
const BTP_RX_TIMEOUT_MS: u64 = 30_000;

/// Receive timeout for a PAFTP (Wi-Fi PAF) session, for the same reasons as
/// `BTP_RX_TIMEOUT_MS`.
const PAFTP_RX_TIMEOUT_MS: u64 = 30_000;

pub const ATT_CHALLENGE_LEN: usize = 16;

canon!(
    ATT_CHALLENGE_LEN,
    ATT_CHALLENGE_ZEROED,
    AttChallenge,
    AttChallengeRef
);

/// A peer's MRP parameters as advertised out of band - the `SAI` / `SII` /
/// `SAT` keys of its mDNS TXT record - for seeding a CASE / PASE handshake
/// with it, see `CaseInitiator::perform`
/// and `PaseInitiator::perform`.
/// `None` leaves the corresponding parameter as it is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PeerMrpParams {
    /// Session Idle Interval in ms
    pub sii: Option<u32>,
    /// Session Active Interval in ms
    pub sai: Option<u32>,
    /// Session Active Threshold in ms
    pub sat: Option<u16>,
}

impl From<&PeerMrpParams> for SessionParameters {
    fn from(params: &PeerMrpParams) -> Self {
        Self {
            sii: params.sii,
            sai: params.sai,
            sat: params.sat,
            ..Default::default()
        }
    }
}

/// The lifecycle state of a [`Session`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SessionState {
    /// The session slot is held for a handshake still in progress (see
    /// [`ReservedSession`]). It does not match any message or lookup, and is
    /// never evicted.
    Reserved,
    /// The session is in use.
    Active,
    /// A CASE session whose peer stopped acknowledging, so it may no longer be
    /// in sync with the peer.
    ///
    /// Like expired sessions, defunct sessions do not initiate new exchanges and are
    /// the prime candidates for eviction. Unlike expired sessions, they still accept
    /// new exchanges from the peer, and the next fresh message received from the peer
    /// makes them active again.
    Defunct,
    /// The session on behalf of which a fabric is removed, or a PASE session that
    /// is no longer needed (see [`Session::expire`]).
    ///
    /// Expired sessions can still process their ongoing exchanges, but do not accept any new ones.
    /// Furthermore, expired sessions are the prime candidates for eviction.
    Expired,
}

impl SessionState {
    const fn new(reserved: bool) -> Self {
        if reserved {
            Self::Reserved
        } else {
            Self::Active
        }
    }
}

pub struct Session {
    // Internal ID which is guaranteeed to be unique accross all sessions and not change when sessions are added/removed
    pub id: u32,
    peer_addr: Address,
    local_nodeid: u64,
    peer_nodeid: Option<u64>,
    // I find the session initiator/responder role getting confused with exchange initiator/responder
    // So, we might keep this as enc_key and dec_key for now
    dec_key: CanonAeadKey,
    enc_key: CanonAeadKey,
    /// The ECDH shared secret computed during the original full CASE
    /// handshake, retained on the session for the sole purpose of
    /// populating `ResumableSession` records for
    /// the resumption cache. Zeroed for non-CASE sessions.
    ///
    /// Kept as a field unconditionally so the `new`/`init` constructors
    /// need no `case-resumption`-specific variant; it is simply written
    /// but never read when resumption is off.
    #[cfg_attr(not(feature = "case-resumption"), allow(dead_code))]
    shared_secret: CanonPkcSharedSecret,
    att_challenge: AttChallenge,
    local_sess_id: u16,
    peer_sess_id: u16,
    msg_ctr: u32,
    rx_ctr_state: RxCtrState,
    mode: SessionMode,
    pub(crate) exchanges: Vec<Option<ExchangeState>, MAX_EXCHANGES>,
    last_use: Instant,
    /// Peer's effective `MRP_SESSION_ACTIVE_INTERVAL` (ms) — drives our
    /// MRP retransmission base interval while the peer is active.
    peer_active_interval_ms: u32,
    /// Peer's effective `MRP_SESSION_IDLE_INTERVAL` (ms) — drives our MRP
    /// retransmission base interval while the peer is idle (see
    /// `peer_active_until`).
    peer_idle_interval_ms: u32,
    /// Peer's effective `MRP_SESSION_ACTIVE_THRESHOLD` (ms).
    peer_active_threshold_ms: u16,
    /// Until when the peer counts as active (the spec's `PeerActiveMode`):
    /// `peer_active_threshold_ms` after we last received a message from it
    /// (the spec's `ActiveTimestamp`).
    ///
    /// A new session starts with the peer idle (`Instant::MIN`), as nothing
    /// tells us yet that it is awake; a session established by a handshake
    /// (see [`ReservedSession::update`]) and one created by an incoming message
    /// have just heard from it.
    peer_active_until: Instant,
    /// Peer's `MAX_TCP_MESSAGE_SIZE`: the largest message it receives over TCP.
    peer_max_tcp_message_size: u32,
    state: SessionState,
}

impl Session {
    /// Return `true` if there is an open exchange on this session.
    pub fn has_exchanges(&self) -> bool {
        self.exchanges.iter().any(Option::is_some)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u32,
        msg_ctr: u32,
        reserved: bool,
        peer_addr: Address,
        peer_nodeid: Option<u64>,
        peer_active_interval_ms: u32,
        peer_idle_interval_ms: u32,
        peer_active_threshold_ms: u16,
    ) -> Self {
        Self {
            id,
            state: SessionState::new(reserved),
            peer_addr,
            local_nodeid: 0,
            peer_nodeid,
            dec_key: CanonAeadKey::new(),
            enc_key: CanonAeadKey::new(),
            shared_secret: CanonPkcSharedSecret::new(),
            att_challenge: AttChallenge::new(),
            peer_sess_id: 0,
            local_sess_id: 0,
            msg_ctr: msg_ctr & MATTER_MSG_CTR_RANGE,
            rx_ctr_state: RxCtrState::new_unsynced(),
            mode: SessionMode::PlainText,
            exchanges: Vec::new(),
            last_use: Instant::now(),
            peer_active_interval_ms,
            peer_idle_interval_ms,
            peer_active_threshold_ms,
            peer_active_until: Instant::MIN,
            peer_max_tcp_message_size: DEFAULT_MAX_TCP_MESSAGE_SIZE,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn init(
        id: u32,
        msg_ctr: u32,
        reserved: bool,
        peer_addr: Address,
        peer_nodeid: Option<u64>,
        peer_active_interval_ms: u32,
        peer_idle_interval_ms: u32,
        peer_active_threshold_ms: u16,
    ) -> impl Init<Self> {
        init!(Self {
            id,
            state: SessionState::new(reserved),
            peer_addr,
            local_nodeid: 0,
            peer_nodeid,
            dec_key <- CanonAeadKey::init(),
            enc_key <- CanonAeadKey::init(),
            shared_secret <- CanonPkcSharedSecret::init(),
            att_challenge <- AttChallenge::init(),
            peer_sess_id: 0,
            local_sess_id: 0,
            msg_ctr: msg_ctr & MATTER_MSG_CTR_RANGE,
            rx_ctr_state: RxCtrState::new_unsynced(),
            mode: SessionMode::PlainText,
            exchanges <- Vec::init(),
            last_use: Instant::now(),
            peer_active_interval_ms,
            peer_idle_interval_ms,
            peer_active_threshold_ms,
            peer_active_until: Instant::MIN,
            peer_max_tcp_message_size: DEFAULT_MAX_TCP_MESSAGE_SIZE,
        })
    }

    /// Get the internal ID of the session
    /// This ID is guaranteed to be unique across all sessions
    pub const fn id(&self) -> u32 {
        self.id
    }

    pub fn get_local_sess_id(&self) -> u16 {
        self.local_sess_id
    }

    #[cfg(test)]
    pub fn set_local_sess_id(&mut self, sess_id: u16) {
        self.local_sess_id = sess_id;
    }

    /// Backdate (or otherwise pin) the last-use timestamp that drives LRU
    /// eviction, so tests can order sessions without waiting on the clock.
    #[cfg(test)]
    pub fn set_last_use(&mut self, at: Instant) {
        self.last_use = at;
    }

    pub(crate) fn set_local_nodeid(&mut self, nodeid: u64) {
        self.local_nodeid = nodeid;
    }

    pub fn get_peer_sess_id(&self) -> u16 {
        self.peer_sess_id
    }

    pub fn get_peer_addr(&self) -> Address {
        self.peer_addr
    }

    pub fn is_encrypted(&self) -> bool {
        match self.mode {
            SessionMode::Case { .. } | SessionMode::Pase { .. } | SessionMode::Group { .. } => true,
            SessionMode::PlainText => false,
        }
    }

    pub fn get_peer_node_id(&self) -> Option<u64> {
        self.peer_nodeid
    }

    pub fn get_local_fabric_idx(&self) -> u8 {
        self.mode.fab_idx()
    }

    pub fn get_session_mode(&self) -> &SessionMode {
        &self.mode
    }

    #[cfg(feature = "groups")]
    pub(crate) fn set_session_mode(&mut self, mode: SessionMode) {
        self.mode = mode;
    }

    pub fn get_peer_active_interval_ms(&self) -> u32 {
        self.peer_active_interval_ms
    }

    pub fn get_peer_idle_interval_ms(&self) -> u32 {
        self.peer_idle_interval_ms
    }

    pub fn get_peer_active_threshold_ms(&self) -> u16 {
        self.peer_active_threshold_ms
    }

    /// Whether the peer is in active mode as far as we can tell (the spec's
    /// `PeerActiveMode`): we received a message from it less than its
    /// `SESSION_ACTIVE_THRESHOLD` ago.
    pub fn is_peer_active(&self) -> bool {
        Instant::now() < self.peer_active_until
    }

    /// Record that we received a message from the peer at `at`.
    fn mark_peer_active(&mut self, at: Instant) {
        self.peer_active_until =
            at.saturating_add(Duration::from_millis(self.peer_active_threshold_ms as u64));
    }

    /// The base MRP retry interval for a message sent to the peer now: its
    /// `SESSION_ACTIVE_INTERVAL` while it is active, its
    /// `SESSION_IDLE_INTERVAL` otherwise.
    pub fn peer_retry_interval_ms(&self) -> u32 {
        if self.is_peer_active() {
            self.peer_active_interval_ms
        } else {
            self.peer_idle_interval_ms
        }
    }

    /// Whether the session runs over a transport that carries large messages, i.e. TCP.
    pub fn supports_large_payload(&self) -> bool {
        !matches!(self.mode, SessionMode::Group { .. }) && self.peer_addr.is_tcp()
    }

    /// The largest application payload of one message to the peer.
    ///
    /// Over TCP that is our TX buffer, bounded by the largest message the peer
    /// receives, but never below the UDP size, which every node receives. All
    /// other messages stay within the UDP size.
    pub fn max_tx_payload_size(&self) -> usize {
        if self.supports_large_payload() {
            (self.peer_max_tcp_message_size as usize)
                .saturating_sub(PacketHdr::HDR_RESERVE + PacketHdr::TAIL_RESERVE)
                .clamp(MAX_TX_UDP_PAYLOAD_SIZE, MAX_TX_PAYLOAD_SIZE)
        } else {
            MAX_TX_UDP_PAYLOAD_SIZE
        }
    }

    /// Record the peer's `session_parameters` (any combination of `sai` /
    /// `sii` / `sat` / `max_tcp_message_size`) for use by MRP retransmission
    /// timing and by the size of TCP messages on later sends to this peer.
    /// Only the fields the peer actually advertised get
    /// overwritten; absent fields leave the seeded default in place so
    /// repeated handshakes don't clobber a stronger earlier hint with a
    /// later-but-emptier one.
    ///
    /// `Some(0)` and intervals above one hour (the spec's maximum) are dropped
    /// (with a warning) — this method runs on handshake TLV from a peer that
    /// is not authenticated yet, and an "interval" of zero would either
    /// collapse the MRP backoff to a tight retransmit loop or, in the SAT
    /// case, mark the session active for zero milliseconds, while an
    /// out-of-range one would stretch our retransmissions and response
    /// timeouts towards the peer to hours. None of these is a legitimate
    /// value, so rejecting them protects against a trivial pre-auth DoS.
    #[inline(never)]
    pub(crate) fn set_peer_session_params(&mut self, params: &SessionParameters) {
        if let Some(sai) = params.sai {
            if (1..=mrp::MRP_MAX_SESSION_INTERVAL_MS).contains(&sai) {
                self.peer_active_interval_ms = sai;
            } else {
                warn!("Peer advertised an out-of-range session_parameters.sai; ignoring");
            }
        }

        if let Some(sii) = params.sii {
            if (1..=mrp::MRP_MAX_SESSION_INTERVAL_MS).contains(&sii) {
                self.peer_idle_interval_ms = sii;
            } else {
                warn!("Peer advertised an out-of-range session_parameters.sii; ignoring");
            }
        }

        if let Some(sat) = params.sat {
            if sat > 0 {
                self.peer_active_threshold_ms = sat;
            } else {
                warn!("Peer advertised session_parameters.sat=0; ignoring");
            }
        }

        // Any value is safe: `max_tx_payload_size` keeps the payload within bounds
        if let Some(size) = params.max_tcp_message_size {
            self.peer_max_tcp_message_size = size;
        }
    }

    /// A random value for the jitter of a retransmission which is scheduled at `now`.
    ///
    /// The message counter of the session starts at a random value. Mixed with the
    /// time, it gives different delays to nodes which retransmit at the same moment.
    pub(crate) fn jitter_rand(&self, now: Instant) -> u8 {
        ((self.msg_ctr ^ now.as_ticks() as u32).wrapping_mul(0x9E37_79B9) >> 24) as u8
    }

    /// Allocate the counter for an outgoing message (see `assign_msg_ctr`).
    fn get_msg_ctr(&mut self) -> u32 {
        let ctr = self.msg_ctr;
        self.msg_ctr += 1;
        ctr
    }

    pub fn get_dec_key(&self) -> Option<CanonAeadKeyRef<'_>> {
        match self.mode {
            SessionMode::Case { .. } | SessionMode::Pase { .. } | SessionMode::Group { .. } => {
                Some(self.dec_key.reference())
            }
            SessionMode::PlainText => None,
        }
    }

    pub fn get_enc_key(&self) -> Option<CanonAeadKeyRef<'_>> {
        match self.mode {
            SessionMode::Case { .. } | SessionMode::Pase { .. } | SessionMode::Group { .. } => {
                Some(self.enc_key.reference())
            }
            SessionMode::PlainText => None,
        }
    }

    /// The ECDH shared secret from the original full CASE handshake,
    /// or `None` for non-CASE sessions. Consumed by the background
    /// snapshot task to build [`crate::sc::case::ResumableSession`]
    /// records — the "SharedSecret" that the Matter spec lists as
    /// part of the Session Resumption State.
    #[cfg(feature = "case-resumption")]
    #[allow(dead_code)]
    pub fn get_shared_secret(&self) -> Option<CanonPkcSharedSecretRef<'_>> {
        match self.mode {
            SessionMode::Case { .. } => Some(self.shared_secret.reference()),
            SessionMode::Pase { .. } | SessionMode::Group { .. } | SessionMode::PlainText => None,
        }
    }

    pub fn get_att_challenge(&self) -> Option<AttChallengeRef<'_>> {
        match self.mode {
            SessionMode::Case { .. } | SessionMode::Pase { .. } => {
                Some(self.att_challenge.reference())
            }
            SessionMode::PlainText | SessionMode::Group { .. } => None,
        }
    }

    /// Whether this is a CASE session to the given peer node ID and fabric index.
    pub(crate) fn is_for_node(&self, fabric_idx: NonZeroU8, peer_node_id: u64) -> bool {
        self.get_local_fabric_idx() == fabric_idx.get()
            && self.peer_nodeid == Some(peer_node_id)
            && self.is_encrypted()
            && !self.is_reserved()
    }

    /// Whether this session is with `peer`, compared canonically: a dual-stack
    /// socket may report a peer as `::ffff:a.b.c.d` on receive while the session
    /// stored the plain `V4` address it was created with (or vice versa). Only the
    /// *comparison* is canonical, not the stored address used for reply routing.
    /// See `Address::canonical`.
    ///
    /// Out of line on purpose: it sits on the receive path of every node, and one
    /// shared copy is cheaper in flash than inlining it at each caller.
    #[inline(never)]
    pub(crate) fn is_peer(&self, peer: &Address) -> bool {
        self.peer_addr.canonical() == peer.canonical()
    }

    pub(crate) fn is_for_rx(&self, rx_peer: &Address, rx_plain: &PlainHdr) -> bool {
        let nodeid_matches = self.peer_nodeid.is_none()
            || rx_plain.get_src_nodeid().is_none()
            || self.peer_nodeid == rx_plain.get_src_nodeid();

        // For an unsecured session *we* initiated (`local_nodeid` is our
        // ephemeral initiator node ID), the peer echoes that ID as the
        // destination node ID of every reply, which is what disambiguates
        // several unsecured sessions to the same peer address (spec).
        //
        // A message without a destination node ID is therefore never a reply
        // on such a session. It is the peer initiating (`PBKDFParamRequest`,
        // `CASESigma1`) and must get a responder session of its own, or the
        // peer's handshake would be answered under our initiator identity.
        //
        // Conversely, a message with one is never for a session where we are
        // the responder (the initiator encloses its ID as the source only): it
        // answers one we initiated, e.g. a `CASESigma2`, while the session of a
        // Check-In from the same peer lingers.
        let dest_nodeid_matches = self.is_encrypted()
            || match self.local_nodeid {
                0 => rx_plain.get_dst_unicast_nodeid().is_none(),
                local => rx_plain.get_dst_unicast_nodeid() == Some(local),
            };

        // Group session IDs are derived from the group key rather than allocated
        // by us, so they may collide with the local ID of a unicast session.
        let is_group = matches!(self.mode, SessionMode::Group { .. });

        nodeid_matches
            && dest_nodeid_matches
            && self.local_sess_id == rx_plain.sess_id
            && is_group == rx_plain.is_group_session()
            && self.is_encrypted() == rx_plain.is_encrypted()
            && !self.is_reserved()
            && self.is_rx_peer(rx_peer, rx_plain)
    }

    /// Whether a message received from `rx_peer` can belong to this session, as
    /// far as the peer's address is concerned.
    ///
    /// A peer may send the messages of one session from different addresses,
    /// e.g. a Thread border router with several IPv6 prefixes picks the source
    /// address per message. So the address is not compared where the message
    /// itself identifies the session:
    /// - CASE / PASE: by our local session ID, and only the right session
    ///   decrypts the message;
    /// - unsecured: by the initiator's ephemeral node ID, which is the source
    ///   node ID when we are the responder and the destination node ID (checked
    ///   by the caller) when we are the initiator.
    ///
    /// This only holds within UDP, as a TCP or BTP address stands for a
    /// connection. Group sessions always keep to their address: those created
    /// on receive are per sender address, and those used for sending carry the
    /// multicast destination.
    fn is_rx_peer(&self, rx_peer: &Address, rx_plain: &PlainHdr) -> bool {
        let identified = match self.mode {
            SessionMode::Case { .. } | SessionMode::Pase { .. } => true,
            SessionMode::PlainText => {
                self.local_nodeid != 0
                    || self.peer_nodeid.is_some() && self.peer_nodeid == rx_plain.get_src_nodeid()
            }
            SessionMode::Group { .. } => false,
        };

        identified && self.peer_addr.is_udp() && rx_peer.is_udp() || self.is_peer(rx_peer)
    }

    pub(crate) fn is_for_tx(&self, session_id: u32) -> bool {
        self.id == session_id
    }

    /// Return the lifecycle state of the session.
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Return `true` if the session is reserved, `false` otherwise.
    pub fn is_reserved(&self) -> bool {
        self.state == SessionState::Reserved
    }

    /// Return `true` if the session is expired.
    pub fn is_expired(&self) -> bool {
        self.state == SessionState::Expired
    }

    /// Return `true` if the session is defunct: its peer stopped acknowledging,
    /// and has not been heard from since.
    pub fn is_defunct(&self) -> bool {
        self.state == SessionState::Defunct
    }

    /// Expire the session, marking it as no longer valid.
    ///
    /// A reserved session is left alone: its handshake either completes it or
    /// removes it.
    pub fn expire(&mut self) {
        if !self.is_reserved() {
            info!("Expiring session with ID {}", self.id);
            self.state = SessionState::Expired;
        }
    }

    /// How long to wait for the peer's answer on this session before giving up
    /// with [`TransportErrorCode::RxTimeout`].
    ///
    /// Mirrors the CHIP SDK's `Session::ComputeRoundTripTimeout`, which is a sum
    /// of three terms rather than a single scaled backoff step:
    ///
    /// - the time our message may spend being retransmitted before it reaches the
    ///   peer, paced by the **peer's** advertised retry interval,
    /// - an allowance for the peer's upper layer to process the request,
    /// - the time the peer's answer may spend being retransmitted before it
    ///   reaches us, paced by **our own** retry interval.
    ///
    /// The two halves deliberately use different inputs: each direction is paced
    /// by the retry configuration of whichever side is doing the sending.
    ///
    /// The outbound half uses the peer's *idle* interval, because we cannot know
    /// whether the peer is awake when we first speak to it, while the inbound half
    /// uses the *active* interval, since the peer is by then answering a message
    /// it has just received. That is the same asymmetry CHIP encodes through its
    /// `isFirstMessageOnExchange` flag.
    ///
    /// Non-UDP transports derive nothing: TCP is a reliable stream with no MRP
    /// ladder to account for, and BTP and PAFTP carry their own acknowledgement timeout.
    pub(crate) fn rx_timeout_ms(&self, local_active_interval_ms: u32) -> u64 {
        match self.peer_addr {
            Address::Tcp(_) => TCP_RX_TIMEOUT_MS,
            Address::Btp(_) => BTP_RX_TIMEOUT_MS,
            Address::Paf(_) => PAFTP_RX_TIMEOUT_MS,
            Address::Udp(_) => {
                // Outbound: our message reaching the peer, paced by the peer's own
                // retry configuration, and allowed to fall back to its idle
                // interval since we cannot know whether it is awake.
                let outbound = mrp::RetransEntry::retransmission_timeout_ms(
                    self.peer_active_interval_ms,
                    self.peer_idle_interval_ms,
                    self.peer_active_threshold_ms,
                    false,
                );

                // Inbound: the peer's answer reaching us, paced by our own retry
                // configuration. Always active - the peer is answering a message
                // it just received, so it is demonstrably awake.
                let inbound = mrp::RetransEntry::retransmission_timeout_ms(
                    local_active_interval_ms,
                    local_active_interval_ms,
                    0,
                    true,
                );

                outbound + mrp::MRP_EXPECTED_PROCESSING_MS + inbound
            }
        }
    }

    pub fn upgrade_fabric_idx(&mut self, fabric_idx: NonZeroU8) -> Result<(), TransportError> {
        if let SessionMode::Pase { fab_idx } = &mut self.mode {
            if *fab_idx == 0 {
                *fab_idx = fabric_idx.get();
            } else {
                // Upgrading a PASE session can happen only once
                Err(TransportErrorCode::InvalidState)?;
            }
        } else {
            // CASE sessions are not upgradeable, as per spec
            // And for plain text sessions - we shoudn't even get here in the first place
            Err(TransportErrorCode::InvalidState)?;
        }

        Ok(())
    }

    /// Update the session state with the data in the received packet headers.
    ///
    /// Return `true` if a new exchange was created, and `false` otherwise.
    #[cfg(any(feature = "groups", test))]
    pub(crate) fn post_recv(
        &mut self,
        rx_peer: &Address,
        rx_header: &PacketHdr,
    ) -> Result<bool, RxError> {
        self.post_recv_undoable(rx_peer, rx_header, &mut None)
    }

    /// As `post_recv`, and set `undo` to the counter state to give back with `unreceive`,
    /// should the message be dropped.
    ///
    /// Only for a reliable message, as its sender retransmits it if it is dropped.
    /// Over TCP and BTP no message is reliable in this sense.
    pub(crate) fn post_recv_undoable(
        &mut self,
        rx_peer: &Address,
        rx_header: &PacketHdr,
        undo: &mut Option<RxCtrState>,
    ) -> Result<bool, RxError> {
        *undo = rx_header
            .proto
            .is_reliable()
            .then(|| self.rx_ctr_state.clone());

        if !self
            .rx_ctr_state
            .post_recv(rx_header.plain.ctr, self.is_encrypted(), false)
        {
            return Err(RxError::Duplicate);
        }

        // Reply to wherever the peer now sends from (see `is_rx_peer`). Only
        // after the counter check, so that a replayed message cannot redirect
        // the session.
        if !self.is_peer(rx_peer) {
            debug!(
                "Session {}: peer address changed from {} to {}",
                self.id, self.peer_addr, rx_peer
            );
            self.peer_addr = *rx_peer;
        }

        // The session lookup (or creation) for the packet has just stamped
        // `last_use` with the time of its reception.
        self.mark_peer_active(self.last_use);

        if self.is_defunct() {
            // The message decrypted with the session keys and is not a duplicate:
            // the peer still has the session, so the acks it sent were only lost.
            info!(
                "Session {}: Heard from the peer again; reviving the session",
                self.id
            );

            self.state = SessionState::Active;
        }

        let exch_index = self.get_exch_for_rx(&rx_header.proto);
        if let Some(exch_index) = exch_index {
            let exch = unwrap!(self.exchanges[exch_index].as_mut());

            exch.post_recv(&rx_header.plain, &rx_header.proto)?;

            Ok(false)
        } else {
            if !rx_header.proto.is_initiator()
                || !MessageMeta::from(&rx_header.proto).is_new_exchange()
            {
                // Do not create a new exchange if the peer is not an initiator, or if
                // the packet is NOT a candidate for a new exchange
                // (i.e. it is a standalone ACK or a SC status response)
                return Err(RxError::NoExchange);
            }

            if self.is_expired() {
                // An expired session does not accept new exchanges. Refusing them
                // here keeps a request from running through ACL checks against a
                // removed fabric; the caller drops it, as it does a message on a
                // session we don't have.
                return Err(RxError::NoSession);
            }

            if let Some(exch_index) =
                self.add_exch(rx_header.proto.exch_id, Role::Responder(Default::default()))
            {
                // unwrap is safe as we just created the exchange
                let exch = unwrap!(self.exchanges[exch_index].as_mut());

                exch.post_recv(&rx_header.plain, &rx_header.proto)?;

                Ok(true)
            } else {
                Err(RxError::NoSpaceExchanges)
            }
        }
    }

    /// Take back the reception of the message with counter `rx_ctr` on the exchange
    /// `exch_index`, as if the network had lost it, so that its retransmission is
    /// received as a new message. `rx_ctr_state` is from `post_recv_undoable`.
    ///
    /// Not possible once the message was acknowledged. The ACK the message carried
    /// stays processed. An exchange which still waits to be accepted was opened by
    /// the message and is removed.
    ///
    /// Only valid while no other message was received since.
    pub(crate) fn unreceive(
        &mut self,
        exch_index: usize,
        rx_ctr_state: &RxCtrState,
        rx_ctr: u32,
    ) -> bool {
        let Some(slot) = self.exchanges.get_mut(exch_index) else {
            return false;
        };

        let Some(exch) = slot.as_mut() else {
            return false;
        };

        let unacknowledged = exch
            .mrp
            .ack
            .as_ref()
            .is_some_and(|ack| ack.msg_ctr == rx_ctr && !ack.acknowledged);

        if !unacknowledged || exch.role.is_dropped_state() {
            return false;
        }

        if exch.role == Role::Responder(ResponderState::AcceptPending) {
            *slot = None;
        } else {
            // Any earlier ack entry was ended by the message's ACK, or was for a message
            // we acknowledged already
            exch.mrp.ack = None;
        }

        self.rx_ctr_state = rx_ctr_state.clone();

        true
    }

    /// Whether the session's peer address is a multicast address — true only
    /// for TX group sessions (see [`Sessions::get_or_create_for_group_tx`]).
    pub(crate) fn is_peer_multicast(&self) -> bool {
        match &self.peer_addr {
            Address::Udp(crate::network::SocketAddr::V6(addr)) => addr.ip().is_multicast(),
            Address::Udp(crate::network::SocketAddr::V4(addr)) => addr.ip().is_multicast(),
            _ => false,
        }
    }

    /// Prepare a message which is sent right away: as `pre_send_queued`, and the message
    /// is numbered too.
    ///
    /// Returns the peer's address and whether the message is a retransmission.
    pub(crate) fn pre_send(
        &mut self,
        exch_index: Option<usize>,
        tx_header: &mut PacketHdr,
    ) -> Result<(Address, bool), TransportError> {
        let (peer, retransmission, numbered) = self.pre_send_queued(exch_index, tx_header)?;

        if !numbered {
            self.assign_msg_ctr(exch_index, tx_header);
        }

        Ok((peer, retransmission))
    }

    /// Whether a duplicate of the peer's message `rx_header` needs a standalone ack.
    ///
    /// Not while our reply on its exchange, which acknowledged it, waits to be
    /// retransmitted: the retransmissions acknowledge it again. Were the reply lost, a
    /// standalone ack would be the first message the peer gets from us, and a peer which
    /// takes every earlier counter as seen would drop the reply's retransmissions.
    pub(crate) fn needs_dup_ack(&self, rx_header: &PacketHdr) -> bool {
        !self.exchanges.iter().flatten().any(|exchange| {
            exchange.is_for_rx(&rx_header.proto) && exchange.mrp.retrans_acks(rx_header.plain.ctr)
        })
    }

    /// Give a message prepared with `pre_send_queued` its counter.
    ///
    /// Messages have to leave in the order of their counters: the peer may synchronize its
    /// replay window to the first message it receives from us, and take every earlier
    /// counter as seen, as the spec says. So the caller numbers a message right before
    /// handing it to the network, under the lock which serializes the sends.
    pub(crate) fn assign_msg_ctr(&mut self, exch_index: Option<usize>, tx_header: &mut PacketHdr) {
        let ctr = self.get_msg_ctr();

        tx_header.plain.ctr = ctr;

        if let Some(exchange) = exch_index.and_then(|index| self.exchanges[index].as_mut()) {
            exchange.mrp.update_msg_ctr(ctr);
        }
    }

    /// Prepare a message to be sent, but leave a new message without its counter: it is
    /// numbered with `assign_msg_ctr` right before it is sent.
    ///
    /// Returns the peer's address, whether the message is a retransmission, and whether
    /// it is numbered already (a retransmission, or a group data message).
    pub(crate) fn pre_send_queued(
        &mut self,
        exch_index: Option<usize>,
        tx_header: &mut PacketHdr,
    ) -> Result<(Address, bool, bool), TransportError> {
        let ctr = if let Some(exchange_index) = exch_index {
            let exchange = unwrap!(self.exchanges[exchange_index].as_mut());
            exchange
                .mrp
                .retrans
                .as_ref()
                // A retransmission: the message was numbered when it was first sent
                .map(|retrans| {
                    retrans
                        .get_msg_ctr()
                        .ok_or(TransportErrorCode::InvalidState)
                })
                .transpose()?
        } else {
            None
        };

        // The group data message counter value reserved (and made durable)
        // for this exchange by `Exchange::initiate_group`.
        #[cfg(feature = "groups")]
        let group_data_ctr = exch_index.and_then(|exchange_index| {
            unwrap!(self.exchanges[exchange_index].as_mut())
                .group_data_ctr
                .take()
        });

        let retransmission = ctr.is_some();

        let is_group = matches!(self.mode, SessionMode::Group { .. });

        // Whether this outbound message is a control-plane message
        // (only MCSP opcodes today). Used to set the `C` bit, to pick
        // DSIZ = 1 vs. the groupcast destination, and to pick the
        // per-session vs. the global group data message counter.
        let is_control = is_group && MessageMeta::from(&tx_header.proto).is_control_msg();

        // For a group session, `local_sess_id == peer_sess_id` — both
        // hold the same Group Session Id derived from the operational
        // group key (see `get_or_create_for_group_rx`) — so this line
        // works uniformly for unicast replies and group control messages.
        tx_header.plain.sess_id = self.get_peer_sess_id();
        let ctr = if let Some(ctr) = ctr {
            Some(ctr)
        } else if is_group && !is_control {
            // Group data messages carry the Global Group Encrypted Data
            // Message Counter — one counter across all groups, so the
            // per-source counter tracking on the receiving side stays
            // monotonic. The value was reserved by
            // `Exchange::initiate_group`, which also made the boundary
            // covering it durable before this send could happen.
            #[cfg(feature = "groups")]
            {
                Some(group_data_ctr.ok_or(TransportErrorCode::InvalidState)?)
            }
            // Group sessions are never created without the `groups` feature.
            #[cfg(not(feature = "groups"))]
            {
                Err(TransportErrorCode::InvalidState)?
            }
        } else {
            None
        };

        tx_header.plain.ctr = ctr.unwrap_or(0);

        // Include the Source Node ID for:
        // - Unsecured initiator sessions (spec).
        // - Every outbound message on a group session, so receivers can
        //   look up the sender's Group Peer State.
        // CASE/PASE responder-side messages omit it.
        tx_header.plain.set_src_nodeid(
            ((!self.is_encrypted() || is_group) && self.local_nodeid != 0)
                .then_some(self.local_nodeid),
        );

        // Destination Node ID (DSIZ):
        // - Plaintext: echo `peer_nodeid` back to the initiator.
        // - Group control (MCSP reply): DSIZ = 1, destination =
        //   originator's Node ID.
        // - Group data: DSIZ = 2, destination = the target Group ID
        //   (carried by the session mode, see `get_or_create_for_group_tx`).
        // - CASE/PASE: no DSIZ; clear.
        #[allow(irrefutable_let_patterns)]
        if self.mode == SessionMode::PlainText || is_control {
            tx_header.plain.set_dst_unicast_nodeid(self.peer_nodeid);
        } else if let SessionMode::Group { group_id, .. } = self.mode {
            tx_header.plain.set_dst_groupcast_nodeid(Some(group_id));
        } else {
            tx_header.plain.set_dst_unicast_nodeid(None);
        }

        if is_group {
            use super::plain_hdr::SecFlags;
            tx_header.plain.sec_flags |= SecFlags::GROUP_SESSION;
            tx_header.plain.set_control_msg(is_control);
        }

        tx_header.proto.adjust_reliability(false, &self.peer_addr);

        if is_group && !is_control {
            // Group DATA messages never use MRP: they are multicast
            // fire-and-forget, so there is nobody to acknowledge them.
            // Group CONTROL messages (MCSP) are unicast-addressed and stay
            // reliable - which is also what keeps their (ephemeral) session
            // alive until the reply has been encoded.
            tx_header.proto.unset_reliable();
            tx_header.proto.set_ack(None);
        }

        if let Some(exchange_index) = exch_index {
            let retry_interval_ms = self.peer_retry_interval_ms();
            let exchange = unwrap!(self.exchanges[exchange_index].as_mut());

            let result = exchange.pre_send(
                &tx_header.plain,
                &mut tx_header.proto,
                ctr,
                retry_interval_ms,
            );

            if matches!(&result, Err(e) if e.code() == TransportErrorCode::TxTimeout)
                && matches!(self.mode, SessionMode::Case { .. })
                && self.state == SessionState::Active
            {
                // The peer never acknowledged, which is the strongest evidence we
                // get that its recorded address no longer reaches it - it may have
                // renumbered, moved subnet, or the address picked out of the
                // resolve was never reachable in the first place.
                //
                // Marking the session defunct keeps it usable for the exchanges
                // already on it (they fail on their own) while making
                // `Transport::initiate` skip it, so the next attempt re-resolves
                // the peer and builds a fresh session against the current
                // candidate list.
                //
                // Unlike expiring it, this does not lock the peer out: only its
                // acks may have been lost, in which case it still considers the
                // session valid and keeps sending on it. Such a message revives
                // the session (see `post_recv`).
                //
                // Only CASE sessions: PASE and plaintext sessions are pinned to
                // an address the caller supplied itself, so there is nothing to
                // re-resolve.
                warn!(
                    "Session {}: Peer did not acknowledge; marking the session as defunct",
                    self.id
                );

                self.state = SessionState::Defunct;
            }

            result?;
        }

        Ok((self.peer_addr, retransmission, ctr.is_some()))
    }

    /// Decode the remaining part of the packet after the plain header and then consume the `ParseBuf`
    /// instance as it no longer would be necessary.
    ///
    /// Returns the range of the decoded packet payload
    pub(crate) fn decode_remaining<C: Crypto>(
        &self,
        crypto: C,
        rx_header: &mut PacketHdr,
        mut pb: ParseBuf,
    ) -> Result<(usize, usize), PacketError> {
        rx_header.decode_remaining(
            crypto,
            self.get_dec_key(),
            self.peer_nodeid.unwrap_or_default(),
            &mut pb,
        )?;

        rx_header.proto.adjust_reliability(true, &self.peer_addr);

        Ok(pb.slice_range())
    }

    pub(crate) fn encode<C: Crypto>(
        &self,
        crypto: C,
        tx: &PacketHdr,
        wb: &mut WriteBuf,
    ) -> Result<(), PacketError> {
        tx.encode(crypto, self.get_enc_key(), self.local_nodeid, wb)
    }

    fn update_last_used(&mut self) {
        self.last_use = Instant::now();
    }

    /// Find the exchange an incoming message belongs to.
    ///
    /// A responder exchange stays in the table until the ack of its last
    /// message has arrived. A new request reusing that exchange ID in the
    /// meantime is therefore matched to the old exchange rather than opening
    /// a new one: the ack it carries is consumed, but the request itself is
    /// only acknowledged, never dispatched. Matter clients open a fresh
    /// exchange per transaction, which avoids this.
    pub(crate) fn get_exch_for_rx(&self, rx_proto: &ProtoHdr) -> Option<usize> {
        self.exchanges
            .iter()
            .enumerate()
            .filter(|(_, exch)| {
                exch.as_ref()
                    .map(|exch| exch.is_for_rx(rx_proto))
                    .unwrap_or(false)
            })
            .map(|(index, _)| index)
            .next()
    }

    pub(crate) fn add_exch(&mut self, exch_id: u16, role: Role) -> Option<usize> {
        let exch_state = Some(ExchangeState {
            exch_id,
            role,
            mrp: ReliableMessage::new(),
            #[cfg(feature = "groups")]
            group_data_ctr: None,
        });

        let exch_index = if self.exchanges.len() < MAX_EXCHANGES {
            let _ = self.exchanges.push(exch_state);

            self.exchanges.len() - 1
        } else {
            let index = self.exchanges.iter().position(Option::is_none);

            if let Some(index) = index {
                self.exchanges[index] = exch_state;

                index
            } else {
                error!(
                    "Too many exchanges for session {} [SID:{:x},RSID:{:x}]; exchange creation failed",
                    self.id,
                    self.get_local_sess_id(),
                    self.get_peer_sess_id()
                );

                return None;
            }
        };

        let exch_id = ExchangeId::new(self.id, exch_index);

        debug!("New exchange: {} :: {:?}", exch_id.display(self), role);

        Some(exch_index)
    }

    pub(crate) fn remove_exch(&mut self, index: usize) -> bool {
        let exchange = unwrap!(self.exchanges[index].as_mut());
        let exchange_id = ExchangeId::new(self.id, index);

        if exchange.mrp.is_retrans_pending() {
            exchange.role.set_dropped_state();
            error!("Exchange {}: A packet is still (re)transmitted! Marking as dropped, but session will be closed", exchange_id.display(self));

            false
        } else if exchange.mrp.is_ack_pending() {
            exchange.role.set_dropped_state();
            mrp_log!(
                "Exchange {}: Pending ACK. Marking as dropped",
                exchange_id.display(self)
            );

            false
        } else {
            trace!("Exchange {}: Dropped cleanly", exchange_id.display(self));
            self.exchanges[index] = None;

            true
        }
    }
}

impl fmt::Display for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "peer: {:?}, peer_nodeid: {:?}, local: {}, remote: {}, msg_ctr: {}, mode: {:?}, ts: {:?}, state: {:?}",
            self.peer_addr,
            self.peer_nodeid,
            self.local_sess_id,
            self.peer_sess_id,
            self.msg_ctr,
            self.mode,
            self.last_use,
            self.state,
        )
    }
}

/// A helper struct for reserving a session slot in the session table when we don't have all the necessary information to create a full session yet.
///
/// Public for testing purposes, but should not be used outside of the transport module.
pub struct ReservedSession<'a> {
    id: u32,
    transport: &'a Transport,
    complete: bool,
}

impl<'a> ReservedSession<'a> {
    pub fn reserve_now<C: Crypto>(
        transport: &'a Transport,
        crypto: C,
    ) -> Result<Self, TransportError> {
        transport.with_sessions(|sessions| {
            let mut rand = crypto
                .weak_rand()
                .map_err(|e| e.convert(TransportErrorCode::Crypto))?;

            let id = sessions
                .add(rand.next_u32(), true, Address::new(), None)?
                .id;

            Ok(Self {
                id,
                transport,
                complete: false,
            })
        })
    }

    pub async fn reserve<C: Crypto>(
        transport: &'a Transport,
        crypto: C,
    ) -> Result<ReservedSession<'a>, TransportError> {
        let session = Self::reserve_now(transport, &crypto);

        if let Ok(session) = session {
            Ok(session)
        } else {
            transport.evict_some_session(&crypto).await?;

            Self::reserve_now(transport, &crypto)
        }
    }

    /// The ID of the reserved session, which it keeps once completed.
    pub const fn id(&self) -> u32 {
        self.id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &mut self,
        local_nodeid: u64,
        peer_nodeid: u64,
        peer_sessid: u16,
        local_sessid: u16,
        peer_addr: Address,
        mode: SessionMode,
        dec_key: Option<CanonAeadKeyRef<'_>>,
        enc_key: Option<CanonAeadKeyRef<'_>>,
        att_challenge: Option<AttChallengeRef<'_>>,
        shared_secret: Option<CanonPkcSharedSecretRef<'_>>,
    ) -> Result<(), TransportError> {
        self.transport.with_sessions(|sessions| {
            self.update_with_sessions(
                sessions,
                local_nodeid,
                peer_nodeid,
                peer_sessid,
                local_sessid,
                peer_addr,
                mode,
                dec_key,
                enc_key,
                att_challenge,
                shared_secret,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_with_sessions(
        &mut self,
        sessions: &mut Sessions,
        local_nodeid: u64,
        peer_nodeid: u64,
        peer_sessid: u16,
        local_sessid: u16,
        peer_addr: Address,
        mode: SessionMode,
        dec_key: Option<CanonAeadKeyRef<'_>>,
        enc_key: Option<CanonAeadKeyRef<'_>>,
        att_challenge: Option<AttChallengeRef<'_>>,
        shared_secret: Option<CanonPkcSharedSecretRef<'_>>,
    ) -> Result<(), TransportError> {
        let session = sessions.get(self.id).ok_or(TransportErrorCode::NoSession)?;

        session.local_nodeid = local_nodeid;
        session.peer_nodeid = Some(peer_nodeid);
        session.peer_sess_id = peer_sessid;
        session.local_sess_id = local_sessid;
        session.peer_addr = peer_addr;
        session.mode = mode;
        // The handshake that establishes the session has just heard from the peer
        session.mark_peer_active(Instant::now());

        if let Some(dec_key) = dec_key {
            session.dec_key.load(dec_key);
        }

        if let Some(enc_key) = enc_key {
            session.enc_key.load(enc_key);
        }

        if let Some(att_challenge) = att_challenge {
            session.att_challenge.load(att_challenge);
        }

        if let Some(shared_secret) = shared_secret {
            session.shared_secret.load(shared_secret);
        }

        Ok(())
    }

    /// Record the peer's MRP `session_parameters` (Sigma1 / Sigma2 /
    /// PBKDFParamRequest / PBKDFParamResponse) on the reserved session so
    /// they are in place by the time it transitions to a full Session.
    /// Per Matter Core spec, MRP retransmission backoff to this
    /// peer should derive from the peer-advertised `sai` (and idle
    /// detection later from `sii`/`sat`).
    pub(crate) fn set_peer_session_params(
        &mut self,
        params: &SessionParameters,
    ) -> Result<(), TransportError> {
        self.transport.with_sessions(|sessions| {
            let session = sessions.get(self.id).ok_or(TransportErrorCode::NoSession)?;
            session.set_peer_session_params(params);
            Ok(())
        })
    }

    /// Set the peer's MRP parameters on a session established by other means
    /// than a CASE / PASE handshake, which would otherwise carry them.
    pub fn set_peer_mrp_params(&mut self, params: &PeerMrpParams) -> Result<(), TransportError> {
        self.set_peer_session_params(&params.into())
    }

    /// Apply the peer's session parameters - an out-of-band hint before the
    /// handshake starts, or what the peer advertised in a handshake message -
    /// to both sessions the handshake involves: the unsecured session the
    /// `exchange_id` exchange runs on, so the rest of the handshake is
    /// retransmitted at the peer's pace, and this reserved session, which
    /// takes the peer over once the handshake completes.
    pub fn apply_peer_session_params(
        &mut self,
        exchange_id: ExchangeId,
        params: &SessionParameters,
    ) -> Result<(), TransportError> {
        self.transport.with_sessions(|sessions| {
            let handshake = sessions
                .get(exchange_id.session_id())
                .ok_or(TransportErrorCode::NoSession)?;
            handshake.set_peer_session_params(params);

            let session = sessions.get(self.id).ok_or(TransportErrorCode::NoSession)?;
            session.set_peer_session_params(params);

            Ok(())
        })
    }

    /// Consumes `self`, so the session is un-reserved by `Drop` before this
    /// returns rather than whenever the caller's binding happens to go out of
    /// scope.
    pub fn complete(mut self) {
        self.complete = true;
    }
}

impl Drop for ReservedSession<'_> {
    fn drop(&mut self) {
        self.transport.with_sessions(|sessions| {
            if self.complete {
                let session = unwrap!(sessions.get(self.id));
                session.state = SessionState::Active;
            } else {
                sessions.remove(self.id);
            }
        })
    }
}

cfg_if! {
    if #[cfg(feature = "max-exchanges-per-session-16")] {
        /// Max number of supported exchanges per session
        pub const MAX_EXCHANGES: usize = 16;
    } else if #[cfg(feature = "max-exchanges-per-session-8")] {
        /// Max number of supported exchanges per session
        pub const MAX_EXCHANGES: usize = 8;
    } else if #[cfg(feature = "max-exchanges-per-session-7")] {
        /// Max number of supported exchanges per session
        pub const MAX_EXCHANGES: usize = 7;
    } else if #[cfg(feature = "max-exchanges-per-session-6")] {
        /// Max number of supported exchanges per session
        pub const MAX_EXCHANGES: usize = 6;
    } else if #[cfg(feature = "max-exchanges-per-session-5")] {
        /// Max number of supported exchanges per session
        pub const MAX_EXCHANGES: usize = 5;
    } else if #[cfg(feature = "max-exchanges-per-session-4")] {
        /// Max number of supported exchanges per session
        pub const MAX_EXCHANGES: usize = 4;
    } else if #[cfg(feature = "max-exchanges-per-session-3")] {
        /// Max number of supported exchanges per session
        pub const MAX_EXCHANGES: usize = 3;
    } else {
        /// Max number of supported exchanges per session
        pub const MAX_EXCHANGES: usize = 5;
    }
}

const MATTER_MSG_CTR_RANGE: u32 = 0x0fffffff;

/// All sessions
pub struct Sessions {
    next_sess_unique_id: u32,
    next_sess_id: u16,
    next_exch_id: u16,
    /// The fast polling interval of this node in ms if it is an ICD, else `0`.
    pub(crate) icd_fast_poll_ms: u32,
    sessions: Vec<Session, MAX_SESSIONS>,
    #[cfg(feature = "groups")]
    group_ctr_store: GroupCtrStore,
    /// The current Global Group Encrypted Data Message Counter reported
    /// to peers as the "Synchronized Counter" in `MsgCounterSyncRsp` and
    /// (once group-data sending is implemented) used to encode outgoing
    /// group data messages.
    ///
    /// `0` means "not yet initialized"; use
    /// [`Sessions::get_or_init_global_group_data_ctr`] to obtain a valid
    /// non-zero value.
    ///
    /// Persisted with an epoch/stride scheme (see
    /// [`Sessions::group_data_ctr_boundary`]) so it never goes backwards
    /// across reboots: a receiver tracking our source in its group counter
    /// store would otherwise reject our post-restart group data messages as
    /// replays until the fresh value exceeded the old one.
    #[cfg(feature = "groups")]
    global_group_data_ctr: u32,
    /// The boundary held in durable storage: it covers exactly the values in
    /// `[global_group_data_ctr, group_data_ctr_boundary)`, since a restart
    /// resumes *at* the stored boundary and is therefore past all of them.
    ///
    /// Equal to [`Sessions::global_group_data_ctr`] when nothing is covered -
    /// the state right after a resume or a first-use seed - which is what
    /// makes [`Sessions::reserve_global_group_data_ctr`] extend the boundary
    /// and demand a write before handing out a value.
    ///
    /// `0` when the counter is not yet initialized.
    #[cfg(feature = "groups")]
    group_data_ctr_boundary: u32,
}

/// How far ahead of the live Global Group Encrypted Data Message Counter the
/// persisted boundary is kept.
///
/// Every crossing costs one KV write, and every restart burns up to this many
/// counter values - so it trades flash wear against counter-space consumption.
/// At 1000, a device sending a group message every second writes once every
/// ~17 minutes.
#[cfg(feature = "groups")]
pub const GROUP_DATA_CTR_EPOCH: u32 = 1000;

impl Sessions {
    /// Create a new Sessions instance.
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            sessions: Vec::new(),
            #[cfg(feature = "groups")]
            group_ctr_store: GroupCtrStore::new(),
            next_sess_unique_id: 0,
            next_sess_id: 1,
            next_exch_id: 0,
            icd_fast_poll_ms: 0,
            #[cfg(feature = "groups")]
            global_group_data_ctr: 0,
            #[cfg(feature = "groups")]
            group_data_ctr_boundary: 0,
        }
    }

    /// Create an in-place initializer for a new Sessions instance.
    pub fn init() -> impl Init<Self> {
        // The `init!` macro does not accept `#[cfg]` on fields, so the two
        // group-only fields force two variants that differ only by them.
        #[cfg(feature = "groups")]
        let r = init!(Self {
            sessions <- Vec::init(),
            group_ctr_store: GroupCtrStore::new(),
            next_sess_unique_id: 0,
            next_sess_id: 1,
            next_exch_id: 0,
            icd_fast_poll_ms: 0,
            global_group_data_ctr: 0,
            group_data_ctr_boundary: 0,
        });
        #[cfg(not(feature = "groups"))]
        let r = init!(Self {
            sessions <- Vec::init(),
            next_sess_unique_id: 0,
            next_sess_id: 1,
            next_exch_id: 0,
            icd_fast_poll_ms: 0,
        });
        r
    }

    pub fn reset(&mut self) {
        self.sessions.clear();
        #[cfg(feature = "groups")]
        {
            self.group_ctr_store = GroupCtrStore::new();
        }
        self.next_sess_id = 1;
        self.next_exch_id = 0;
        // Deliberately keep `global_group_data_ctr`: a `reset` isn't a
        // factory reset, and rolling it back would break peers that
        // just learned it via MCSP.
    }
}

/// Group (multicast) session handling: on-the-fly key derivation for received
/// group-encrypted messages, and the global group data-message counter. Behind
/// the `groups` feature — a unicast-only device never creates group sessions.
#[cfg(feature = "groups")]
impl Sessions {
    /// Re-hydrate the Global Group Encrypted Data Message Counter from the
    /// provided KV store.
    ///
    /// Resuming at the stored boundary puts the counter past every value the
    /// previous run may have used - otherwise peers tracking us in their group
    /// counter store would drop our post-restart group messages as replays.
    ///
    /// Nothing is written here: the resumed counter covers no values yet, so
    /// the first group send extends the boundary and stores it before its
    /// value reaches the wire. A node that never sends a group message
    /// therefore never writes this key.
    ///
    /// An absent key means "first boot": the counter is instead seeded
    /// randomly on first use, which likewise stores its boundary first.
    ///
    /// So does a key that cannot be loaded, at a small risk of repeating a value
    /// the previous run used with the same group keys: the counter wraps within
    /// its whole range, so no value is certain to be past the previous run's.
    pub fn load_persist<S: KvBlobStoreAccess>(&mut self, kv: S) -> Result<(), PersistError> {
        let boundary = Persist::new(kv).load(GROUP_DATA_COUNTER_KEY, |data| {
            Ok::<_, PersistError>(u32::from_le_bytes(
                data.try_into()
                    .map_err(|_| PersistErrorCode::InvalidValue)?,
            ))
        })?;

        if let Some(boundary) = boundary {
            self.resume_global_group_data_ctr(boundary);
        }

        Ok(())
    }

    /// Factory-reset the Global Group Encrypted Data Message Counter - both
    /// in-memory and in the provided KV store.
    ///
    /// Unlike [`Sessions::reset`], which deliberately keeps the counter
    /// running, a factory reset drops every fabric and group key, so no peer
    /// can still be tracking this node's counter. The next group send seeds it
    /// afresh at random and stores the new boundary before going on the wire.
    pub fn reset_persist<S: KvBlobStore>(
        &mut self,
        mut store: S,
        buf: &mut [u8],
    ) -> Result<(), PersistError> {
        self.global_group_data_ctr = 0;
        self.group_data_ctr_boundary = 0;

        store.remove(GROUP_DATA_COUNTER_KEY, buf)?;

        Ok(())
    }

    /// Return the current Global Group Encrypted Data Message Counter,
    /// lazily initialized to a random value in `[1, 2^28 - 1]` on first
    /// access. The upper 4 bits are kept zero to leave headroom for
    /// wrap-safe monotonic growth.
    pub fn get_or_init_global_group_data_ctr<C: Crypto>(
        &mut self,
        crypto: C,
    ) -> Result<u32, CryptoError> {
        if self.global_group_data_ctr == 0 {
            // Draw once and fall back to 1 in the (astronomically
            // unlikely) all-zero case; peers ignore a `MsgCounterSyncRsp`
            // whose Synchronized Counter is 0.
            let candidate = crypto.rand()?.next_u32() & MATTER_MSG_CTR_RANGE;
            self.set_global_group_data_ctr(if candidate == 0 { 1 } else { candidate });
        }
        Ok(self.global_group_data_ctr)
    }

    /// Resume the Global Group Encrypted Data Message Counter at `start` - the
    /// boundary read back from durable storage, which is past every value the
    /// previous run may have used.
    pub fn resume_global_group_data_ctr(&mut self, start: u32) {
        self.set_global_group_data_ctr(if start == 0 { 1 } else { start });
    }

    /// Set the live counter, with the stored boundary covering nothing beyond
    /// it: the next reservation is what extends the boundary by an epoch and
    /// demands it be written.
    fn set_global_group_data_ctr(&mut self, value: u32) {
        self.global_group_data_ctr = value;
        self.group_data_ctr_boundary = value;
    }

    /// Advance a counter value by `delta`, staying inside the Matter message
    /// counter range and skipping 0 (the "uninitialized" marker here, and a
    /// value peers ignore in `MsgCounterSyncRsp`).
    fn advance_group_data_ctr(value: u32, delta: u32) -> u32 {
        let next = value.wrapping_add(delta) & MATTER_MSG_CTR_RANGE;
        if next == 0 {
            1
        } else {
            next
        }
    }

    /// Reserve the counter value for one outgoing group data message,
    /// lazily initializing the counter if this is the first use.
    ///
    /// Returns `(value, boundary_to_persist)`. The caller MUST durably store
    /// `boundary_to_persist` (when `Some`) *before* putting `value` on the
    /// wire: only then is a restart guaranteed to resume past it. Group data
    /// messages are one-per-exchange, so exactly one value is reserved per
    /// [`crate::exchange::Exchange::initiate_group`].
    #[must_use = "a returned boundary must be persisted before the value is sent"]
    pub fn reserve_global_group_data_ctr<C: Crypto>(
        &mut self,
        crypto: C,
    ) -> Result<(u32, Option<u32>), CryptoError> {
        // First use: seed the counter at random.
        self.get_or_init_global_group_data_ctr(crypto)?;

        // The stored boundary covers `[ctr, boundary)`. Once the counter has
        // caught up with it, the value about to be handed out is not covered
        // by anything durable: move the boundary an epoch further and have the
        // caller store it before sending. The counter advances one at a time,
        // so this happens exactly once per epoch.
        let to_persist = if self.global_group_data_ctr == self.group_data_ctr_boundary {
            self.group_data_ctr_boundary =
                Self::advance_group_data_ctr(self.global_group_data_ctr, GROUP_DATA_CTR_EPOCH);

            Some(self.group_data_ctr_boundary)
        } else {
            None
        };

        let value = self.global_group_data_ctr;

        self.global_group_data_ctr = Self::advance_group_data_ctr(value, 1);

        Ok((value, to_persist))
    }

    /// Get or create a TX group session for sending group data messages to
    /// `(fab_idx, group_id)`.
    ///
    /// The mirror image of [`Sessions::get_or_create_for_group_rx`]: keyed
    /// with the group's *active* operational key (the epoch key with the
    /// highest start time — RX tries all of them instead), carrying the
    /// derived Group Session ID in both session-id slots, and addressed at
    /// the group's multicast address per its multicast-address policy.
    ///
    /// Also seeds the Global Group Encrypted Data Message Counter, which
    /// [`Session::pre_send`] stamps into every outgoing group data message
    /// (via [`Sessions::next_global_group_data_ctr`]).
    pub(crate) fn get_or_create_for_group_tx<C: Crypto>(
        &mut self,
        crypto: C,
        fabrics: &Fabrics,
        fab_idx: NonZeroU8,
        group_id: u16,
    ) -> Result<&mut Session, TransportError> {
        use crate::fabric::MulticastAddrPolicy;
        use crate::network::{SocketAddr, SocketAddrV6};

        let fabric = fabrics
            .fabric(fab_idx)
            .map_err(|e| e.convert(TransportErrorCode::NotFound))?;

        // The group's security material: the first key set mapped to the
        // group, with its active epoch key.
        let map_entry = fabric
            .groups()
            .key_map_iter()
            .find(|entry| entry.group_id == group_id)
            .ok_or(TransportErrorCode::NotFound)?;
        let key_set = fabric
            .groups()
            .key_set_get(map_entry.group_key_set_id)
            .ok_or(TransportErrorCode::NotFound)?;
        let epoch_key_entry = key_set
            .epoch_keys
            .iter()
            .max_by_key(|entry| entry.epoch_start_time)
            .ok_or(TransportErrorCode::NotFound)?;

        let mut derived = KeySet::new();
        derived
            .update(
                &crypto,
                epoch_key_entry.epoch_key.reference(),
                &fabric.compressed_fabric_id(),
            )
            .map_err(|e| e.convert(TransportErrorCode::Crypto))?;
        let op_key = derived.op_key();
        let session_id = derive_group_session_id(&crypto, op_key)
            .map_err(|e| e.convert(TransportErrorCode::Crypto))?;

        // Destination: the group's multicast address, per its policy. A
        // group the sender is no member of (a sender-only role) has no
        // group-table entry and uses the `PerGroup` default.
        let ip = match fabric
            .groups()
            .get(group_id)
            .map(|entry| entry.effective_mcast_policy())
            .unwrap_or(MulticastAddrPolicy::PerGroup)
        {
            MulticastAddrPolicy::IanaAddr => crate::utils::ipv6::IANA_GROUPCAST_MULTICAST_ADDR,
            MulticastAddrPolicy::PerGroup => {
                crate::utils::ipv6::compute_group_multicast_addr(fabric.fabric_id(), group_id)
            }
        };
        let peer = Address::Udp(SocketAddr::V6(SocketAddrV6::new(
            ip,
            crate::MATTER_PORT,
            0,
            0,
        )));
        let fabric_node_id = fabric.node_id();

        // Seed the global data counter while we hold a crypto instance.
        self.get_or_init_global_group_data_ctr(&crypto)
            .map_err(|e| e.convert(TransportErrorCode::Crypto))?;

        // Reuse a previously-created TX session for this group: same mode
        // and the multicast peer address (RX-created group sessions carry
        // the sender's unicast address instead), still keyed with the
        // active key — checked via the derived Group Session ID, so a key
        // rotation transparently rolls onto a fresh session.
        let existing = self.sessions.iter().position(|sess| {
            matches!(
                sess.mode,
                SessionMode::Group {
                    fab_idx: f,
                    group_id: g
                } if f == fab_idx && g == group_id
            ) && sess.peer_addr == peer
                && sess.local_sess_id == session_id
        });

        if let Some(index) = existing {
            let session = unwrap!(self.sessions.get_mut(index));
            session.update_last_used();
            return Ok(session);
        }

        let mut rand = crypto
            .weak_rand()
            .map_err(|e| e.convert(TransportErrorCode::Crypto))?;

        let session = match self.add(rand.next_u32(), false, peer, None) {
            Ok(session) => session,
            Err(_) => {
                // Session table is full; evict an expired session or one that is not
                // a live CASE session, whose peer would not be told
                if let Some(lru_id) = self.get_non_case_session_for_eviction().map(|sess| sess.id) {
                    debug!("Group TX: Evicting session {} to make room", lru_id);
                    self.remove(lru_id);
                    self.add(rand.next_u32(), false, peer, None)?
                } else {
                    return Err(TransportErrorCode::ResourceExhausted.into());
                }
            }
        };

        session.set_session_mode(SessionMode::Group { fab_idx, group_id });
        session.local_sess_id = session_id;
        session.peer_sess_id = session_id;
        // Group sessions always emit their Source Node ID.
        session.set_local_nodeid(fabric_node_id);
        session.enc_key.load(op_key);
        session.dec_key.load(op_key);

        debug!(
            "Group TX: Created group session for fab_idx={}, group_id=0x{:04x}, dst={}",
            fab_idx, group_id, peer
        );

        let session = unwrap!(self.sessions.last_mut());
        session.update_last_used();

        Ok(session)
    }

    /// Attempt to decrypt and accept a group-encrypted message.
    ///
    /// Handles two flavors of incoming group-encrypted packet:
    ///
    /// * Multicast group data message (groupcast destination Node ID):
    ///   match `(session_id, group_id)` against the fabric's group key
    ///   map, try each candidate operational key, and validate the
    ///   group data message counter (trust-first).
    /// * Unicast group-encrypted control message (unicast destination
    ///   Node ID equal to one of our fabric identities), e.g. an
    ///   MCSP `MsgCounterSyncReq`. There is no `group_id` filter here;
    ///   every group key mapped for the matching fabric is tried.
    ///
    /// On success the derived operational key is copied onto the newly
    /// created session (both `enc_key` and `dec_key`) so downstream
    /// handlers — in particular the MCSP responder — can encrypt their
    /// reply with the same key.
    ///
    /// Returns the created session and payload range, mirroring how
    /// unicast uses `get_for_rx()` + `decode_remaining()`.
    pub(crate) fn get_or_create_for_group_rx<const N: usize, C: Crypto>(
        &mut self,
        crypto: C,
        fabrics: &Fabrics,
        packet: &mut Packet<N>,
    ) -> Result<(&mut Session, (usize, usize)), RxError> {
        let src_nodeid = packet
            .header
            .plain
            .get_src_nodeid()
            .ok_or_else(|| PacketError::new(PacketErrorCode::Invalid))?;
        // Either DSIZ = 2 (groupcast) or DSIZ = 1 (unicast to us, MCSP-style).
        // Anything else is malformed.
        let dst_group_id = packet.header.plain.get_dst_groupcast_nodeid();
        let dst_unicast_nodeid = packet.header.plain.get_dst_unicast_nodeid();

        if dst_group_id.is_none() && dst_unicast_nodeid.is_none() {
            return Err(PacketError::new(PacketErrorCode::Invalid).into());
        }

        let expected_sess_id = packet.header.plain.sess_id;
        let is_control = packet.header.plain.is_control_msg();
        // A privacy-encoded header has its counter and node IDs obfuscated:
        // only the key that decrypts the message reveals them, so the group
        // and the destination are matched once a candidate key revealed them
        let privacy = packet.header.plain.is_privacy();

        debug!(
            "Group: Attempting decrypt for PEER={:?} SID=0x{:04x}, GRP={:?}, DSTU={:?}, SRC=0x{:016x}, CTR={}, C={}, P={}",
            packet.peer,
            expected_sess_id,
            dst_group_id,
            dst_unicast_nodeid,
            src_nodeid,
            packet.header.plain.ctr,
            is_control,
            privacy
        );

        // Save the message so we can restore it between decryption attempts
        let msg_len = packet.buf.len() - packet.payload_start;
        let mut saved_msg = [0u8; 1280];

        if msg_len > saved_msg.len() {
            return Err(PacketError::new(PacketErrorCode::BufferTooSmall).into());
        }

        saved_msg[..msg_len].copy_from_slice(&packet.buf[packet.payload_start..]);

        // Derive keys on-the-fly and try each one. When a key decrypts,
        // we remember its operational key material so we can copy it
        // onto the created session (needed by the MCSP responder to
        // encrypt its reply with the same key).
        //
        // `effective_group_id` is:
        //   * the incoming groupcast id for the multicast flow, or
        //   * for the unicast/MCSP flow, the first group_id that maps to
        //     the matching key set (or 0 when the key set has no
        //     mapping) — MCSP itself is bound to a key, not a group, so
        //     any value is acceptable here.
        struct GroupKeyFound {
            fab_idx: NonZeroU8,
            group_id: u16,
            fabric_node_id: u64,
            op_key: CanonAeadKey,
            payload_range: (usize, usize),
        }

        let mut group_key_found: Option<GroupKeyFound> = None;
        // Whether at least one candidate key matched the message's group
        // session ID (and was therefore actually tried for decryption) -
        // distinguishes "authentication failed" from "no key available"
        // for Groupcast testing-mode diagnostics.
        let mut key_attempted = false;

        'outer: for fabric in fabrics.iter() {
            // For unicast (MCSP) messages the destination Node ID must
            // match one of our fabric identities; skip fabrics whose
            // node id doesn't match, to avoid pointlessly trying keys
            // that could not have secured a reply to us.
            if let Some(dst_node) = dst_unicast_nodeid {
                if !privacy && fabric.node_id() != dst_node {
                    continue;
                }
            }

            let fab_idx = fabric.fab_idx();
            let compressed_fabric_id = fabric.compressed_fabric_id();
            let fabric_node_id = fabric.node_id();

            for map_entry in fabric.groups().key_map_iter() {
                // Multicast: restrict to the target group. Unicast MCSP:
                // any mapping is a candidate — the request is bound to
                // a key, not a group.
                if let Some(gid) = dst_group_id {
                    if !privacy && map_entry.group_id != gid {
                        continue;
                    }
                }

                let is_for_us = |plain: &PlainHdr| {
                    if dst_group_id.is_some() {
                        plain.get_dst_groupcast_nodeid() == Some(map_entry.group_id)
                    } else {
                        plain.get_dst_unicast_nodeid() == Some(fabric_node_id)
                    }
                };

                let Some(key_set_entry) = fabric.groups().key_set_get(map_entry.group_key_set_id)
                else {
                    continue;
                };

                for epoch_key_entry in key_set_entry.epoch_keys.iter() {
                    let mut temp_key_set = KeySet::new();

                    if temp_key_set
                        .update(
                            &crypto,
                            epoch_key_entry.epoch_key.reference(),
                            &compressed_fabric_id,
                        )
                        .is_err()
                    {
                        continue;
                    }

                    let op_key_ref = temp_key_set.op_key();

                    let Ok(session_id) = derive_group_session_id(&crypto, op_key_ref) else {
                        continue;
                    };

                    if session_id != expected_sess_id {
                        continue;
                    }

                    key_attempted = true;

                    if let Some(payload_range) = Self::try_group_decrypt(
                        &crypto,
                        packet,
                        &saved_msg[..msg_len],
                        op_key_ref,
                        is_for_us,
                    ) {
                        // Copy the op key so it survives past `temp_key_set`.
                        let mut op_key_owned = crate::crypto::AEAD_KEY_ZEROED;
                        op_key_owned.load(op_key_ref);
                        let effective_group_id = packet
                            .header
                            .plain
                            .get_dst_groupcast_nodeid()
                            .unwrap_or(map_entry.group_id);
                        group_key_found = Some(GroupKeyFound {
                            fab_idx,
                            group_id: effective_group_id,
                            fabric_node_id,
                            op_key: op_key_owned,
                            payload_range,
                        });

                        break 'outer;
                    }
                }
            }
        }

        if group_key_found.is_none() {
            debug!(
                "Group: No key could decrypt the message (SID=0x{:04x}, GRP={:?}, DSTU={:?})",
                expected_sess_id, dst_group_id, dst_unicast_nodeid
            );
        }

        // `NoSession` = no candidate key was available for this message;
        // `NotAuthenticated` = candidate key(s) matched the group session ID
        // but none authenticated the message. The distinction feeds the
        // `GroupcastTesting` event's result field (`NoAvailableKey` vs
        // `FailedAuth`).
        let GroupKeyFound {
            fab_idx,
            group_id,
            fabric_node_id,
            op_key,
            payload_range,
        } = group_key_found.ok_or(if key_attempted {
            RxError::NotAuthenticated
        } else {
            RxError::NoSession
        })?;

        // Read again: decrypting revealed them if they were obfuscated
        let src_nodeid = packet
            .header
            .plain
            .get_src_nodeid()
            .ok_or_else(|| PacketError::new(PacketErrorCode::Invalid))?;
        let msg_ctr = packet.header.plain.ctr;

        // Only data messages participate in this dedup: control
        // messages (`C = 1`) live on a separate control-counter space
        // that we don't track yet, and are trust-first regardless.
        if !is_control
            && !self
                .group_ctr_store
                .post_recv(fab_idx.get(), src_nodeid, msg_ctr)
        {
            debug!(
                "Group: Duplicate message counter {} from node 0x{:016x} fab_idx={}",
                msg_ctr, src_nodeid, fab_idx
            );

            return Err(RxError::Duplicate);
        }

        // Create ephemeral group session
        let peer = packet.peer;
        let mut rand = crypto.weak_rand()?;

        let session = match self.add(rand.next_u32(), false, peer, Some(src_nodeid)) {
            Ok(session) => session,
            Err(_) => {
                // Session table is full; evict an expired session or one that is not
                // a live CASE session, whose peer would not be told
                if let Some(lru_id) = self.get_non_case_session_for_eviction().map(|sess| sess.id) {
                    debug!("Group: Evicting session {} to make room", lru_id);
                    self.remove(lru_id);
                    self.add(rand.next_u32(), false, peer, Some(src_nodeid))
                        .map_err(|_| RxError::NoSpaceSessions)?
                } else {
                    return Err(RxError::NoSpaceSessions);
                }
            }
        };

        session.set_session_mode(SessionMode::Group { fab_idx, group_id });
        session.local_sess_id = expected_sess_id;
        // Mirror the group session id onto the peer side so `pre_send`
        // emits the correct value when we reply.
        session.peer_sess_id = expected_sess_id;
        // Group sessions always emit their Source Node ID, so `pre_send`
        // needs this set to our identity for the matching fabric.
        session.set_local_nodeid(fabric_node_id);
        // Keep the operational key on the session so downstream
        // handlers (e.g. MCSP responder) can encrypt the reply with the
        // same key that decrypted the request.
        session.dec_key.load(op_key.reference());
        session.enc_key.load(op_key.reference());

        debug!(
            "Group: Created group session for fab_idx={}, group_id=0x{:04x}, src_nodeid=0x{:016x}",
            fab_idx, group_id, src_nodeid
        );

        // Re-borrow the current created session for returning
        let session = unwrap!(self.sessions.last_mut());
        session.update_last_used();

        Ok((session, payload_range))
    }

    /// Try to decrypt a group message with a candidate key, if its header
    /// says it is for us.
    /// Restores the message before attempting, and reveals its header if it
    /// is privacy-encoded.
    /// On success, returns the payload range; the packet buffer contains decrypted data.
    fn try_group_decrypt<const N: usize, C: Crypto>(
        crypto: C,
        packet: &mut Packet<N>,
        saved_msg: &[u8],
        op_key: CanonAeadKeyRef<'_>,
        is_for_us: impl Fn(&PlainHdr) -> bool,
    ) -> Option<(usize, usize)> {
        // Restore message
        let start = packet.payload_start;
        let msg = &mut packet.buf[start..start + saved_msg.len()];
        msg.copy_from_slice(saved_msg);

        if packet.header.plain.is_privacy() {
            let mut privacy_key = crate::crypto::AEAD_KEY_ZEROED;
            if privacy::derive_privacy_key(&crypto, op_key, &mut privacy_key).is_err()
                || privacy::apply(&crypto, privacy_key.reference(), msg).is_err()
            {
                return None;
            }
        }

        // Re-create ParseBuf and re-parse plain header
        let mut pb = ParseBuf::new(&mut packet.buf[packet.payload_start..]);
        if packet.header.plain.decode(&mut pb).is_err() {
            error!("Plain header parse error");
            return None;
        }

        if !is_for_us(&packet.header.plain) {
            return None;
        }

        let src_nodeid = packet.header.plain.get_src_nodeid()?;

        if packet
            .header
            .decode_remaining(crypto, Some(op_key), src_nodeid, &mut pb)
            .is_ok()
        {
            packet.header.proto.adjust_reliability(true, &packet.peer);
            Some(pb.slice_range())
        } else {
            None
        }
    }
}

impl Sessions {
    pub fn get_next_sess_id(&mut self) -> u16 {
        let mut next_sess_id: u16;
        loop {
            next_sess_id = self.next_sess_id;

            // Increment next sess id
            self.next_sess_id = self.next_sess_id.overflowing_add(1).0;
            if self.next_sess_id == 0 {
                self.next_sess_id = 1;
            }

            // Ensure the currently selected id doesn't match any existing session
            if self
                .sessions
                .iter()
                .all(|sess| sess.get_local_sess_id() != next_sess_id)
            {
                break;
            }
        }
        next_sess_id
    }

    pub fn get_next_exch_id<C: Crypto>(&mut self, crypto: C) -> Result<u16, TransportError> {
        if self.next_exch_id == 0 {
            // Per the Matter Core spec, the first exchange ID of an initiator
            // node must be a random integer, with all subsequent ones
            // incrementing by one. Seeding is lazy because the constructors
            // have no access to an RNG (`Sessions::new` is `const`).
            //
            // `0` is unambiguous as the "not seeded yet" sentinel, because the
            // counter below never assumes that value.
            let mut rand = crypto
                .rand()
                .map_err(|e| e.convert(TransportErrorCode::Crypto))?;
            let candidate = rand.next_u32() as u16;
            self.next_exch_id = if candidate == 0 { 1 } else { candidate };
        }

        let mut next_exch_id: u16;
        loop {
            next_exch_id = self.next_exch_id;

            // Increment next exch id
            self.next_exch_id = self.next_exch_id.overflowing_add(1).0;
            if self.next_exch_id == 0 {
                self.next_exch_id = 1;
            }

            // Ensure the currently selected id doesn't match any existing exchange
            if self
                .sessions
                .iter()
                .flat_map(|sess| sess.exchanges.iter())
                .filter_map(|exch| exch.as_ref())
                .all(|exch| {
                    !matches!(exch.role, Role::Responder(_)) || exch.exch_id != next_exch_id
                })
            {
                break;
            }
        }

        Ok(next_exch_id)
    }

    /// The session to evict to make room in a full table: an idle plaintext
    /// session, else an expired or defunct one, else the least-recently-used one.
    ///
    /// Plaintext sessions go first: without exchanges they hold nothing worth
    /// keeping, and the transport removes them anyway once no packet waiting to
    /// be sent refers to them.
    ///
    /// A CASE session of a fabric holding no more than its
    /// [`CASE_SESSIONS_PER_FABRIC`] share is passed over while any other session
    /// can be evicted, so that a fabric using more than its share gives up its
    /// surplus before another fabric loses one of the sessions it is guaranteed.
    ///
    /// Reserved sessions and sessions with exchanges are never evicted.
    pub fn get_session_for_eviction(&mut self) -> Option<&mut Session> {
        let index = self.eviction_candidate(true)?;

        Some(&mut self.sessions[index])
    }

    /// Like [`Self::get_session_for_eviction`], but never picks a live CASE
    /// session, for callers that evict without a `CloseSession` to the peer.
    #[cfg(feature = "groups")]
    fn get_non_case_session_for_eviction(&mut self) -> Option<&mut Session> {
        let index = self.eviction_candidate(false)?;

        Some(&mut self.sessions[index])
    }

    /// The evictable session of the lowest rank, and of those the least recently
    /// used: an idle plaintext session, then an expired or defunct one, then one
    /// that is not a CASE session within its fabric's share, then (with
    /// `live_case`) any other.
    ///
    /// Apart from expired and defunct ones, sessions used in the current tick
    /// are passed over.
    fn eviction_candidate(&self, live_case: bool) -> Option<usize> {
        let now = Instant::now();

        self.sessions
            .iter()
            .enumerate()
            .filter(|(_, sess)| Self::is_evictable(sess))
            .filter_map(|(index, sess)| {
                let stale = sess.last_use < now;

                let rank = if sess.mode == SessionMode::PlainText && stale {
                    0
                } else if matches!(sess.state, SessionState::Expired | SessionState::Defunct) {
                    1
                } else if !stale || matches!(sess.mode, SessionMode::Case { .. }) && !live_case {
                    return None;
                } else if self.is_within_fabric_share(sess) {
                    3
                } else {
                    2
                };

                Some(((rank, sess.last_use), index))
            })
            .min_by_key(|(key, _)| *key)
            .map(|(_, index)| index)
    }

    /// Whether `sess` is a CASE session of a fabric holding no more than its
    /// [`CASE_SESSIONS_PER_FABRIC`] share.
    fn is_within_fabric_share(&self, sess: &Session) -> bool {
        let SessionMode::Case { fab_idx, .. } = sess.mode else {
            return false;
        };

        self.sessions
            .iter()
            .filter(|other| {
                matches!(other.mode, SessionMode::Case { fab_idx: idx, .. } if idx == fab_idx)
            })
            .count()
            <= CASE_SESSIONS_PER_FABRIC
    }

    fn is_evictable(sess: &Session) -> bool {
        !sess.is_reserved() && sess.exchanges.iter().all(Option::is_none)
    }

    pub fn add(
        &mut self,
        msg_ctr: u32,
        reserved: bool,
        peer_addr: Address,
        peer_nodeid: Option<u64>,
    ) -> Result<&mut Session, TransportError> {
        let session_id = self.next_sess_unique_id;

        self.next_sess_unique_id += 1;
        if self.next_sess_unique_id > 0x0fff_ffff {
            // Reserve the upper 4 bits for the exchange index
            self.next_sess_unique_id = 0;
        }

        // Until the peer advertises its own session parameters - in the
        // handshake, or out of band - it is assumed to use the spec defaults.
        let session = Session::init(
            session_id,
            msg_ctr,
            reserved,
            peer_addr,
            peer_nodeid,
            mrp::MRP_BASE_RETRY_INTERVAL_MS,
            mrp::MRP_DEFAULT_IDLE_INTERVAL_MS,
            mrp::MRP_DEFAULT_ACTIVE_THRESHOLD_MS,
        );

        self.sessions
            .push_init(session.into_fallible::<TransportError>(), || {
                TransportErrorCode::ResourceExhausted.into()
            })?;

        Ok(unwrap!(self.sessions.last_mut()))
    }

    /// Remove the session with the given ID, if it exists.
    ///
    /// Returns `Some(Session)` if a session with the given ID was found and removed, or `None` otherwise.
    pub fn remove(&mut self, id: u32) -> Option<Session> {
        if let Some(index) = self.sessions.iter().position(|sess| sess.id == id) {
            info!("Removing session with ID {}", self.sessions[index].id);
            Some(self.sessions.swap_remove(index))
        } else {
            None
        }
    }

    /// Remove every session matching `predicate`, returning how many were
    /// dropped.
    ///
    /// Sessions still being established (reserved) are neither offered to the
    /// predicate nor removed: yanking one out from under an in-flight handshake
    /// would break invariants that handshake relies on.
    pub fn remove_where<F>(&mut self, mut predicate: F) -> usize
    where
        F: FnMut(&Session) -> bool,
    {
        let mut removed = 0;

        while let Some(index) = self
            .sessions
            .iter()
            .position(|sess| !sess.is_reserved() && predicate(sess))
        {
            info!("Removing session with ID {}", self.sessions[index].id);
            self.sessions.swap_remove(index);
            removed += 1;
        }

        removed
    }

    /// Remove every plaintext session without exchanges, returning how many
    /// were removed.
    ///
    /// Such a session is of no further use, but a packet waiting to be sent
    /// may still refer to it, so the caller must make sure that none does.
    pub(crate) fn remove_idle_plaintext(&mut self) -> usize {
        let mut removed = 0;

        while let Some(index) = self
            .sessions
            .iter()
            .position(|sess| sess.mode == SessionMode::PlainText && Self::is_evictable(sess))
        {
            self.sessions.swap_remove(index);
            removed += 1;
        }

        removed
    }

    /// Expire every session matching `predicate`, returning how many were
    /// expired.
    ///
    /// Sessions still being established (reserved) are neither offered to the
    /// predicate nor removed: yanking one out from under an in-flight handshake
    /// would break invariants that handshake relies on.
    pub fn expire_where<F>(&mut self, mut predicate: F) -> usize
    where
        F: FnMut(&Session) -> bool,
    {
        let mut expired = 0;

        for sess in self.sessions.iter_mut() {
            if !sess.is_reserved() && predicate(sess) {
                sess.expire();
                expired += 1;
            }
        }

        expired
    }

    /// Remove every session associated with the given fabric, optionally expiring a specific session instead of removing it.
    ///
    /// Returns the number of sessions removed or expired.
    pub fn remove_for_fabric(
        &mut self,
        fabric_idx: NonZeroU8,
        expire_sess_id: Option<u32>,
    ) -> usize {
        let mut removed = self.remove_where(|sess| {
            sess.get_local_fabric_idx() == fabric_idx.get() && Some(sess.id) != expire_sess_id
        });
        removed += self.expire_where(|sess| Some(sess.id) == expire_sess_id);

        removed
    }

    /// Remove every CASE session associated with the given fabric and given peer id
    ///
    /// Returns the number of sessions removed.
    pub fn remove_case_for_peer(&mut self, fab_idx: NonZeroU8, peer_id: NodeId) -> usize {
        self.remove_where(|sess| {
            matches!(sess.get_session_mode(), SessionMode::Case { .. })
                && sess.get_local_fabric_idx() == fab_idx.get()
                && sess.get_peer_node_id() == Some(peer_id)
        })
    }

    /// Remove every PASE session, optionally expiring a specific session instead of removing it.
    ///
    /// Returns the number of sessions removed or expired.
    pub fn remove_pase(&mut self, expire_sess_id: Option<u32>) -> usize {
        let mut removed = self.remove_where(|sess| {
            matches!(sess.get_session_mode(), SessionMode::Pase { .. })
                && Some(sess.id) != expire_sess_id
        });
        removed += self.expire_where(|sess| {
            matches!(sess.get_session_mode(), SessionMode::Pase { .. })
                && Some(sess.id) == expire_sess_id
        });

        removed
    }

    pub fn get(&mut self, id: u32) -> Option<&mut Session> {
        let mut session = self.sessions.iter_mut().find(|sess| sess.id == id);

        if let Some(session) = session.as_mut() {
            session.update_last_used();
        }

        session
    }

    /// Find the operational (CASE) session for a `(fabric, node)` pair.
    ///
    /// Operational sessions are by definition encrypted and on a real fabric,
    /// so the lookup always matches an encrypted session - there is no
    /// "unsecured by node" lookup (unsecured/PASE sessions carry no operational
    /// identity).
    pub fn get_for_node(
        &mut self,
        fabric_idx: NonZeroU8,
        peer_node_id: u64,
    ) -> Option<&mut Session> {
        // Prefer a TCP-backed session (larger payloads, no MRP fragmentation
        // limits) over UDP when both are available for the same peer. This
        // is required e.g. for the WebRTC Transport Provider's outbound
        // `Answer(sdp)` invoke whose payload can easily exceed a UDP MTU.
        //
        // Among sessions of the same transport, prefer the most recently used
        // one: when several CASE sessions to the same peer exist, the freshest
        // is the one the peer is actually communicating on, so reports and other
        // outbound traffic reach the session it is listening on.
        let idx = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.state == SessionState::Active && s.is_for_node(fabric_idx, peer_node_id)
            })
            .max_by_key(|(_, s)| (s.peer_addr.is_tcp(), s.last_use))
            .map(|(i, _)| i)?;

        let session = &mut self.sessions[idx];

        session.update_last_used();

        Some(session)
    }

    pub(crate) fn get_for_rx(
        &mut self,
        rx_peer: &Address,
        rx_plain: &PlainHdr,
    ) -> Option<&mut Session> {
        let mut session = self
            .sessions
            .iter_mut()
            .find(|sess| sess.is_for_rx(rx_peer, rx_plain));

        if let Some(session) = session.as_mut() {
            session.update_last_used();
        }

        session
    }

    pub(crate) fn get_for_tx(&mut self, session_id: u32) -> Option<&mut Session> {
        let mut session = self
            .sessions
            .iter_mut()
            .find(|sess| sess.is_for_tx(session_id));

        if let Some(session) = session.as_mut() {
            session.update_last_used();
        }

        session
    }

    pub(crate) fn get_exch<F>(&mut self, f: F) -> Option<(&mut Session, usize)>
    where
        F: Fn(&Session, &ExchangeState) -> bool,
    {
        let exch = self
            .sessions
            .iter()
            .flat_map(|sess| {
                sess.exchanges
                    .iter()
                    .enumerate()
                    .filter_map(move |(exch_index, exch)| {
                        exch.as_ref().map(|exch| (sess, exch, exch_index))
                    })
            })
            .filter(|(sess, exch, _)| f(sess, exch))
            .map(|(sess, _, exch_index)| (sess.id, exch_index))
            .next();

        if let Some((id, exch_index)) = exch {
            let session = unwrap!(self.get(id));
            session.update_last_used();

            Some((session, exch_index))
        } else {
            None
        }
    }

    /// Iterate over the sessions
    pub fn iter(&self) -> impl Iterator<Item = &Session> {
        self.sessions.iter()
    }

    /// Mutably iterate over the sessions
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Session> {
        self.sessions.iter_mut()
    }
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for Sessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{{[")?;
        for s in &self.sessions {
            writeln!(f, "{{ {}, }},", s)?;
        }
        write!(f, "], next_sess_id: {}", self.next_sess_id)?;
        write!(f, "}}")
    }
}

/// Derive the Group Session ID from an operational group key.
///
/// Per Matter Spec:
/// ```text
/// GroupKeyHash = Crypto_KDF(
///     InputKey = OperationalGroupKey,
///     Salt     = [],
///     Info     = "GroupKeyHash",
///     Length   = 16 bits
/// )
/// GroupSessionId = (GroupKeyHash[0] << 8) | GroupKeyHash[1]
/// ```
pub fn derive_group_session_id<C: Crypto>(
    crypto: C,
    op_key: CanonAeadKeyRef<'_>,
) -> Result<u16, CryptoError> {
    const GRP_KEY_HASH_INFO: &[u8] = b"GroupKeyHash";

    let mut hash = CryptoSensitive::<2>::new();

    crypto
        .kdf()?
        .expand(&[], op_key, GRP_KEY_HASH_INFO, &mut hash)?;

    let bytes = hash.access();
    Ok(((bytes[0] as u16) << 8) | (bytes[1] as u16))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::crypto::{test_only_crypto, AEAD_KEY_ZEROED};
    use crate::network::{Address, BtAddr};

    use super::*;

    #[test]
    fn test_next_sess_id_doesnt_reuse() {
        let mut sm = Sessions::new();
        let sess = unwrap!(sm.add(0, false, Address::default(), None));
        sess.set_local_sess_id(1);
        assert_eq!(sm.get_next_sess_id(), 2);
        assert_eq!(sm.get_next_sess_id(), 3);
        let sess = unwrap!(sm.add(0, false, Address::default(), None));
        sess.set_local_sess_id(4);
        assert_eq!(sm.get_next_sess_id(), 5);
    }

    #[test]
    fn test_next_sess_id_overflows() {
        let mut sm = Sessions::new();
        let sess = unwrap!(sm.add(0, false, Address::default(), None));
        sess.set_local_sess_id(1);
        assert_eq!(sm.get_next_sess_id(), 2);
        sm.next_sess_id = 65534;
        assert_eq!(sm.get_next_sess_id(), 65534);
        assert_eq!(sm.get_next_sess_id(), 65535);
        assert_eq!(sm.get_next_sess_id(), 2);
    }

    /// The receive timeout is derived per transport: only UDP has an MRP ladder
    /// to account for, while TCP and BTP carry their own reliability underneath.
    #[test]
    fn rx_timeout_is_per_transport() {
        use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

        let addr = |f: fn(SocketAddr) -> Address| {
            f(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                5540,
                0,
                0,
            )))
        };

        let session = |peer_addr| Session::new(1, 0, false, peer_addr, None, 300, 5000, 4000);

        assert_eq!(
            session(addr(Address::Tcp)).rx_timeout_ms(300),
            TCP_RX_TIMEOUT_MS
        );
        assert_eq!(
            session(Address::Btp(BtAddr([0; 6]))).rx_timeout_ms(300),
            BTP_RX_TIMEOUT_MS
        );

        // UDP sums both directions of the MRP ladder plus the processing
        // allowance, and is therefore strictly larger than either ladder alone.
        let udp = session(addr(Address::Udp)).rx_timeout_ms(300);
        let one_ladder = mrp::RetransEntry::retransmission_timeout_ms(300, 300, 0, true);

        assert_eq!(
            udp,
            one_ladder + mrp::MRP_EXPECTED_PROCESSING_MS + one_ladder
        );
        assert!(udp > one_ladder + mrp::MRP_EXPECTED_PROCESSING_MS);
    }

    /// The receive timeout must outlast the send-side give-up, or a peer that is
    /// merely slow would be abandoned before its answer could arrive.
    #[test]
    fn rx_timeout_outlasts_the_send_side_give_up() {
        use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

        let peer_addr = Address::Udp(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            5540,
            0,
            0,
        )));

        let rx = Session::new(1, 0, false, peer_addr, None, 300, 5000, 4000).rx_timeout_ms(300);
        let give_up = mrp::RetransEntry::retransmission_timeout_ms(300, 5000, 4000, false);

        assert!(
            rx > give_up,
            "receive timeout {rx}ms must exceed the retransmission give-up {give_up}ms"
        );
    }

    #[test]
    fn test_derive_group_session_id() {
        // Spec test vector:
        // Operational Group Key: a6:f5:30:6b:af:6d:05:0a:f2:3b:a4:bd:6b:9d:d9:60
        // Expected GroupSessionId: 0xB9F7 (47607)
        let op_key_bytes: [u8; 16] = [
            0xa6, 0xf5, 0x30, 0x6b, 0xaf, 0x6d, 0x05, 0x0a, 0xf2, 0x3b, 0xa4, 0xbd, 0x6b, 0x9d,
            0xd9, 0x60,
        ];

        let mut op_key = AEAD_KEY_ZEROED;
        op_key.try_load_from_slice(&op_key_bytes).unwrap();

        let crypto = test_only_crypto();
        let session_id = derive_group_session_id(&crypto, op_key.reference()).unwrap();

        assert_eq!(
            session_id, 0xB9F7,
            "Group Session ID mismatch: got 0x{:04X}, expected 0xB9F7",
            session_id
        );
    }

    /// The persisted-boundary bookkeeping of the global group data message
    /// counter. The invariant under test: every reserved value is covered by
    /// a boundary the caller was told to persist BEFORE that value can be
    /// sent - so a restart always resumes past everything handed out.
    #[cfg(feature = "groups")]
    #[test]
    fn test_group_data_ctr_reserve_boundary() {
        let crypto = test_only_crypto();

        let mut sessions = Sessions::new();

        // Resuming at a stored boundary covers nothing yet.
        sessions.resume_global_group_data_ctr(1000);

        // The first reservation hands out the stored boundary itself - past
        // every value the previous run could have used - and returns the new
        // boundary, to be made durable before that value is sent.
        let (value, boundary) = sessions.reserve_global_group_data_ctr(&crypto).unwrap();
        assert_eq!(value, 1000);
        assert_eq!(boundary, Some(1000 + GROUP_DATA_CTR_EPOCH));

        // The rest of the epoch is already covered, so no further writes are
        // demanded - and every handed-out value stays below what is durable.
        let durable = boundary.unwrap();
        for expected in 1001..1000 + GROUP_DATA_CTR_EPOCH {
            let (value, boundary) = sessions.reserve_global_group_data_ctr(&crypto).unwrap();
            assert_eq!(value, expected);
            assert_eq!(boundary, None);
            assert!(value < durable);
        }

        // The first value the stored boundary does *not* cover is the boundary
        // itself - reserving it demands the next one be written first.
        let (value, boundary) = sessions.reserve_global_group_data_ctr(&crypto).unwrap();
        assert_eq!(value, durable);
        assert_eq!(boundary, Some(1000 + 2 * GROUP_DATA_CTR_EPOCH));
    }

    /// A first-ever reservation seeds the counter and demands its boundary be
    /// persisted before the value is used - no send can precede a write.
    #[cfg(feature = "groups")]
    #[test]
    fn test_group_data_ctr_first_reservation_persists() {
        let crypto = test_only_crypto();

        let mut sessions = Sessions::new();

        let (value, boundary) = sessions.reserve_global_group_data_ctr(&crypto).unwrap();

        assert_ne!(value, 0);
        let boundary = boundary.expect("the first reservation must demand a persist");
        assert!(value < boundary);
    }

    /// The counter and its boundary stay inside the Matter message counter
    /// range and never land on 0 (the "uninitialized" marker, and a value
    /// peers ignore in `MsgCounterSyncRsp`).
    #[cfg(feature = "groups")]
    #[test]
    fn test_group_data_ctr_wraps_within_range() {
        let crypto = test_only_crypto();
        let top = MATTER_MSG_CTR_RANGE;

        let mut sessions = Sessions::new();
        sessions.resume_global_group_data_ctr(top);

        assert_eq!(
            sessions.reserve_global_group_data_ctr(&crypto).unwrap().0,
            top
        );
        // `top + 1` masks to 0 -> skipped to 1.
        assert_eq!(
            sessions.reserve_global_group_data_ctr(&crypto).unwrap().0,
            1
        );

        // A boundary that would land on 0 is likewise skipped.
        let mut sessions = Sessions::new();
        sessions.resume_global_group_data_ctr(top + 1 - GROUP_DATA_CTR_EPOCH);
        assert_eq!(
            sessions.reserve_global_group_data_ctr(&crypto).unwrap().1,
            Some(1)
        );
    }

    /// The safety invariant of the epoch scheme, checked across the 28-bit
    /// wrap: at every point, the boundary last handed out for persisting is a
    /// value that has *not* been used yet. A restart resumes exactly there, so
    /// this is what guarantees no counter value is ever re-issued - which for
    /// group messages would repeat an AEAD nonce under the same group key.
    #[cfg(all(feature = "groups", feature = "std"))]
    #[test]
    fn test_group_data_ctr_persist_covers_every_value_across_wrap() {
        let crypto = test_only_crypto();

        let mut sessions = Sessions::new();

        // Start two epochs below the top of the range, so the walk below runs
        // through the wrap.
        let start = MATTER_MSG_CTR_RANGE - 2 * GROUP_DATA_CTR_EPOCH;
        sessions.resume_global_group_data_ctr(start);

        let mut used = std::collections::HashSet::new();
        let mut last_stored = start;

        for _ in 0..5 * GROUP_DATA_CTR_EPOCH {
            let (value, boundary) = sessions.reserve_global_group_data_ctr(&crypto).unwrap();

            // `initiate_group` writes the boundary before the value is sent.
            if let Some(boundary) = boundary {
                last_stored = boundary;
            }

            used.insert(value);

            assert!(
                !used.contains(&last_stored),
                "a restart would resume at an already used counter value"
            );
        }
    }

    /// A resume value of 0 (a corrupt/blank stored boundary) must not leave
    /// the counter in the "uninitialized" state.
    #[cfg(feature = "groups")]
    #[test]
    fn test_group_data_ctr_resume_zero() {
        let crypto = test_only_crypto();

        let mut sessions = Sessions::new();
        sessions.resume_global_group_data_ctr(0);

        assert_eq!(
            sessions.reserve_global_group_data_ctr(&crypto).unwrap().0,
            1
        );
    }

    /// A UDP peer address on the given port, so sessions can be told apart.
    fn udp(port: u16) -> Address {
        use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

        Address::Udp(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            port,
            0,
            0,
        )))
    }

    /// A TCP peer address on the given port.
    fn tcp(port: u16) -> Address {
        use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

        Address::Tcp(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            port,
            0,
            0,
        )))
    }

    fn fab(idx: u8) -> NonZeroU8 {
        unwrap!(NonZeroU8::new(idx))
    }

    /// Add a session with the given mode and return its unique ID.
    fn add_with_mode(sm: &mut Sessions, mode: SessionMode) -> u32 {
        let sess = unwrap!(sm.add(0, false, Address::default(), None));
        sess.mode = mode;
        sess.id
    }

    /// Add an encrypted CASE session to a specific peer on a specific fabric.
    fn add_for_node(sm: &mut Sessions, fab_idx: NonZeroU8, peer_node_id: u64) -> u32 {
        let sess = unwrap!(sm.add(0, false, Address::default(), Some(peer_node_id),));
        sess.mode = SessionMode::Case {
            fab_idx,
            cat_ids: Default::default(),
        };
        sess.id
    }

    fn ids(sm: &Sessions) -> Vec<u32, MAX_SESSIONS> {
        sm.iter().map(|sess| sess.id).collect()
    }

    /// Make sure the clock is past the tick values the eviction tests pin
    /// sessions to, since eviction only considers sessions used before "now".
    fn advance_clock_past(ticks: u64) {
        while Instant::now() <= Instant::from_ticks(ticks) {
            core::hint::spin_loop();
        }
    }

    /// Tearing down one device must drop that device's sessions and nothing
    /// else. A session left behind after the peer has discarded its half is
    /// one the peer ignores, so anything sent on it waits out the MRP retries.
    #[test]
    fn remove_where_targets_only_the_matching_peer() {
        const DEV_A: u64 = 0x1111;
        const DEV_B: u64 = 0x2222;

        // What a controller means by "this device's sessions".
        let for_node = |fabric_idx: NonZeroU8, node_id: u64| {
            move |sess: &Session| {
                sess.is_encrypted()
                    && sess.get_local_fabric_idx() == fabric_idx.get()
                    && sess.get_peer_node_id() == Some(node_id)
            }
        };

        let mut sm = Sessions::new();

        let a1 = add_for_node(&mut sm, fab(1), DEV_A);
        let a2 = add_for_node(&mut sm, fab(1), DEV_A);
        let sibling = add_for_node(&mut sm, fab(1), DEV_B);
        // Same node ID, different fabric - must survive.
        let other_fabric = add_for_node(&mut sm, fab(2), DEV_A);

        assert_eq!(sm.remove_where(for_node(fab(1), DEV_A)), 2);

        let left = ids(&sm);
        assert!(!left.contains(&a1));
        assert!(!left.contains(&a2));
        assert!(left.contains(&sibling));
        assert!(left.contains(&other_fabric));

        // Idempotent - a second teardown of the same peer is a no-op.
        assert_eq!(sm.remove_where(for_node(fab(1), DEV_A)), 0);
    }

    /// A reserved session is mid-handshake: the predicate must never see it, let
    /// alone remove it.
    #[test]
    fn remove_where_never_touches_a_reserved_session() {
        let mut sm = Sessions::new();

        let live = add_for_node(&mut sm, fab(1), 0x1111);
        let reserved = unwrap!(sm.add(0, true, Address::default(), None)).id;

        // A predicate that would otherwise take everything.
        assert_eq!(sm.remove_where(|_| true), 1);

        let left = ids(&sm);
        assert!(!left.contains(&live));
        assert!(left.contains(&reserved), "reserved session was removed");
    }

    /// Only plaintext sessions without exchanges are removed: not one with an
    /// exchange, not a reserved one (which is plaintext until its handshake
    /// completes), and not a secure one.
    #[test]
    fn remove_idle_plaintext_leaves_sessions_in_use() {
        let mut sm = Sessions::new();

        let idle = add_with_mode(&mut sm, SessionMode::PlainText);
        let busy = add_with_mode(&mut sm, SessionMode::PlainText);
        unwrap!(unwrap!(sm.get(busy)).add_exch(1, Role::Initiator(Default::default())));
        let reserved = unwrap!(sm.add(0, true, Address::default(), None)).id;
        let pase = add_with_mode(&mut sm, SessionMode::Pase { fab_idx: 1 });
        let case = add_for_node(&mut sm, fab(1), 0x1111);

        assert_eq!(sm.remove_idle_plaintext(), 1);

        let left = ids(&sm);
        assert!(!left.contains(&idle));
        for id in [busy, reserved, pase, case] {
            assert!(left.contains(&id));
        }
    }

    /// Expiring a reserved session, in bulk or directly, leaves it reserved:
    /// only its handshake completes or removes it.
    #[test]
    fn expiry_never_touches_a_reserved_session() {
        let mut sm = Sessions::new();

        let reserved = unwrap!(sm.add(0, true, Address::default(), None)).id;

        assert_eq!(sm.expire_where(|_| true), 0);

        unwrap!(sm.get(reserved)).expire();
        assert_eq!(unwrap!(sm.get(reserved)).state(), SessionState::Reserved);
    }

    /// The table fills up to `MAX_SESSIONS`, then refuses; removing a session
    /// hands it back and frees its slot.
    #[test]
    fn add_fills_to_capacity_and_remove_frees_slot() {
        let mut sm = Sessions::new();

        for i in 0..MAX_SESSIONS {
            let sess = unwrap!(sm.add(0, false, udp(i as u16), None));
            assert_eq!(sess.id, i as u32);
        }

        let err = unwrap!(sm.add(0, false, Address::default(), None).err());
        assert_eq!(err.code(), TransportErrorCode::ResourceExhausted);
        assert_eq!(sm.iter().count(), MAX_SESSIONS);

        assert!(sm.remove(u32::MAX).is_none());

        let removed = unwrap!(sm.remove(1));
        assert_eq!(removed.id, 1);
        assert_eq!(removed.get_peer_addr(), udp(1));
        assert_eq!(sm.iter().count(), MAX_SESSIONS - 1);
        assert!(!ids(&sm).contains(&1));

        // The freed slot is usable again, and the unique ID keeps counting up
        // (the refused add above consumed one as well).
        let sess = unwrap!(sm.add(0, false, Address::default(), None));
        assert_eq!(sess.id, MAX_SESSIONS as u32 + 1);
    }

    /// Eviction picks the least recently used session, skipping reserved ones
    /// and ones that still carry an exchange, and finds nothing otherwise.
    #[test]
    fn eviction_picks_least_recently_used_idle_session() {
        let mut sm = Sessions::new();

        let a = add_with_mode(&mut sm, SessionMode::PlainText);
        let b = add_with_mode(&mut sm, SessionMode::PlainText);
        let c = add_with_mode(&mut sm, SessionMode::PlainText);

        unwrap!(sm.get(a)).set_last_use(Instant::from_ticks(3));
        unwrap!(sm.get(b)).set_last_use(Instant::from_ticks(1));
        unwrap!(sm.get(c)).set_last_use(Instant::from_ticks(2));
        advance_clock_past(3);

        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, b);

        // A reserved slot is never evicted, even if it is the oldest.
        unwrap!(sm.get(b)).state = SessionState::Reserved;
        unwrap!(sm.get(b)).set_last_use(Instant::from_ticks(1));
        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, c);

        // Neither is a session with an exchange still on it.
        unwrap!(unwrap!(sm.get(c)).add_exch(1, Role::Responder(Default::default())));
        unwrap!(sm.get(c)).set_last_use(Instant::from_ticks(2));
        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, a);

        unwrap!(unwrap!(sm.get(a)).add_exch(1, Role::Initiator(Default::default())));
        unwrap!(sm.get(a)).set_last_use(Instant::from_ticks(3));
        assert!(sm.get_session_for_eviction().is_none());

        // Dropping the exchange makes the session evictable again.
        assert!(unwrap!(sm.get(a)).remove_exch(0));
        unwrap!(sm.get(a)).set_last_use(Instant::from_ticks(3));
        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, a);
    }

    /// An expired session is evicted ahead of older, still-valid ones, but the
    /// reserved / in-use exclusions still apply to it.
    #[test]
    fn eviction_prefers_expired_session() {
        let mut sm = Sessions::new();

        let old = add_with_mode(&mut sm, SessionMode::Pase { fab_idx: 1 });
        let expired = add_with_mode(&mut sm, SessionMode::Pase { fab_idx: 1 });

        unwrap!(sm.get(old)).set_last_use(Instant::from_ticks(1));
        unwrap!(sm.get(expired)).set_last_use(Instant::MAX);
        unwrap!(sm.get(expired)).state = SessionState::Expired;
        advance_clock_past(1);

        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, expired);

        unwrap!(unwrap!(sm.get(expired)).add_exch(1, Role::Responder(Default::default())));
        unwrap!(sm.get(expired)).set_last_use(Instant::MAX);
        unwrap!(sm.get(old)).set_last_use(Instant::from_ticks(1));
        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, old);
    }

    /// A CASE session within its fabric's share is evicted only when nothing
    /// else can be: a newer session that belongs to no fabric goes first.
    #[test]
    fn eviction_passes_over_case_sessions_within_their_fabric_share() {
        let mut sm = Sessions::new();

        let mut case = Vec::<u32, MAX_SESSIONS>::new();
        for i in 0..CASE_SESSIONS_PER_FABRIC {
            let id = add_for_node(&mut sm, fab(1), i as u64);
            unwrap!(sm.get(id)).set_last_use(Instant::from_ticks(i as u64 + 1));
            unwrap!(case.push(id));
        }

        let plain = add_with_mode(&mut sm, SessionMode::PlainText);
        unwrap!(sm.get(plain)).set_last_use(Instant::from_ticks(100));
        advance_clock_past(100);

        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, plain);

        sm.remove(plain);
        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, case[0]);
    }

    /// A fabric holding more than its share gives up its surplus before another
    /// fabric loses a session within its share, even an older one.
    #[test]
    fn eviction_takes_from_a_fabric_over_its_share() {
        let mut sm = Sessions::new();

        let other = add_for_node(&mut sm, fab(2), 100);
        unwrap!(sm.get(other)).set_last_use(Instant::from_ticks(1));

        let mut over = Vec::<u32, MAX_SESSIONS>::new();
        for i in 0..=CASE_SESSIONS_PER_FABRIC {
            let id = add_for_node(&mut sm, fab(1), i as u64);
            unwrap!(sm.get(id)).set_last_use(Instant::from_ticks(i as u64 + 10));
            unwrap!(over.push(id));
        }
        advance_clock_past(100);

        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, over[0]);

        // A caller that evicts without a `CloseSession` takes no live CASE
        // session at all.
        #[cfg(feature = "groups")]
        assert!(sm.get_non_case_session_for_eviction().is_none());
    }

    /// An idle plaintext session is evicted ahead of older sessions that are
    /// still valid, including CASE sessions of a fabric over its share, but not
    /// while it carries an exchange.
    #[test]
    fn eviction_prefers_idle_plaintext_session() {
        let mut sm = Sessions::new();

        let mut over = Vec::<u32, MAX_SESSIONS>::new();
        for i in 0..=CASE_SESSIONS_PER_FABRIC {
            let id = add_for_node(&mut sm, fab(1), i as u64);
            unwrap!(sm.get(id)).set_last_use(Instant::from_ticks(i as u64 + 1));
            unwrap!(over.push(id));
        }

        let pase = add_with_mode(&mut sm, SessionMode::Pase { fab_idx: 1 });
        unwrap!(sm.get(pase)).set_last_use(Instant::from_ticks(50));

        let plain = add_with_mode(&mut sm, SessionMode::PlainText);
        unwrap!(sm.get(plain)).set_last_use(Instant::from_ticks(100));
        advance_clock_past(100);

        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, plain);
        #[cfg(feature = "groups")]
        assert_eq!(unwrap!(sm.get_non_case_session_for_eviction()).id, plain);

        // A handshake still in progress on it keeps it.
        unwrap!(unwrap!(sm.get(plain)).add_exch(1, Role::Initiator(Default::default())));
        unwrap!(sm.get(plain)).set_last_use(Instant::from_ticks(100));

        assert_eq!(unwrap!(sm.get_session_for_eviction()).id, over[0]);
        #[cfg(feature = "groups")]
        assert_eq!(unwrap!(sm.get_non_case_session_for_eviction()).id, pase);
    }

    /// Removing a fabric's sessions drops every session on that fabric
    /// (including a PASE session promoted onto it) except the excluded one,
    /// which is only marked expired; other fabrics' sessions are untouched.
    #[test]
    fn remove_for_fabric_honours_exclusion() {
        let mut sm = Sessions::new();

        let case1a = add_with_mode(
            &mut sm,
            SessionMode::Case {
                fab_idx: fab(1),
                cat_ids: Default::default(),
            },
        );
        let case1b = add_with_mode(
            &mut sm,
            SessionMode::Case {
                fab_idx: fab(1),
                cat_ids: Default::default(),
            },
        );
        let pase1 = add_with_mode(&mut sm, SessionMode::Pase { fab_idx: 1 });
        let case2 = add_with_mode(
            &mut sm,
            SessionMode::Case {
                fab_idx: fab(2),
                cat_ids: Default::default(),
            },
        );
        let pase0 = add_with_mode(&mut sm, SessionMode::Pase { fab_idx: 0 });
        let plain = add_with_mode(&mut sm, SessionMode::PlainText);

        sm.remove_for_fabric(fab(1), Some(case1a));

        let remaining = ids(&sm);
        assert!(remaining.contains(&case1a));
        assert!(!remaining.contains(&case1b));
        assert!(!remaining.contains(&pase1));
        assert!(remaining.contains(&case2));
        assert!(remaining.contains(&pase0));
        assert!(remaining.contains(&plain));

        assert!(unwrap!(sm.get(case1a)).is_expired());
        assert!(!unwrap!(sm.get(case2)).is_expired());

        // Without an exclusion, the whole fabric goes; an unknown exclusion
        // is harmless.
        sm.remove_for_fabric(fab(1), None);
        assert!(!ids(&sm).contains(&case1a));

        sm.remove_for_fabric(fab(2), Some(u32::MAX));
        assert!(!ids(&sm).contains(&case2));
        assert_eq!(sm.iter().count(), 2);
    }

    /// Removing PASE sessions drops both unpromoted and promoted ones, keeps
    /// the excluded one as expired, and never touches CASE / plaintext
    /// sessions - even when named as the exclusion.
    #[test]
    fn remove_pase_honours_exclusion() {
        let mut sm = Sessions::new();

        let pase0 = add_with_mode(&mut sm, SessionMode::Pase { fab_idx: 0 });
        let pase1 = add_with_mode(&mut sm, SessionMode::Pase { fab_idx: 1 });
        let case1 = add_with_mode(
            &mut sm,
            SessionMode::Case {
                fab_idx: fab(1),
                cat_ids: Default::default(),
            },
        );
        let plain = add_with_mode(&mut sm, SessionMode::PlainText);

        sm.remove_pase(Some(pase0));

        let remaining = ids(&sm);
        assert!(remaining.contains(&pase0));
        assert!(!remaining.contains(&pase1));
        assert!(remaining.contains(&case1));
        assert!(remaining.contains(&plain));
        assert!(unwrap!(sm.get(pase0)).is_expired());

        // Naming a non-PASE session as the exclusion does not expire it.
        sm.remove_pase(Some(case1));
        assert!(!ids(&sm).contains(&pase0));
        assert!(!unwrap!(sm.get(case1)).is_expired());

        sm.remove_pase(None);
        assert_eq!(sm.iter().count(), 2);
    }

    /// `get` finds a session by its unique ID and refreshes its last-use
    /// stamp; `iter` walks the table in insertion order.
    #[test]
    fn get_and_iter() {
        let mut sm = Sessions::new();

        let a = add_with_mode(&mut sm, SessionMode::PlainText);
        let b = add_with_mode(&mut sm, SessionMode::PlainText);
        let c = add_with_mode(&mut sm, SessionMode::PlainText);

        assert_eq!(ids(&sm).as_slice(), &[a, b, c]);
        assert!(sm.get(u32::MAX).is_none());

        unwrap!(sm.get(b)).set_last_use(Instant::MAX);
        let sess = unwrap!(sm.get(b));
        assert_eq!(sess.id, b);
        assert!(sess.last_use < Instant::MAX);
    }

    /// The next local session ID skips over every ID a live session holds.
    #[test]
    fn next_sess_id_skips_ids_in_use() {
        let mut sm = Sessions::new();

        for sess_id in [5, 6, 7] {
            let sess = unwrap!(sm.add(0, false, Address::default(), None));
            sess.set_local_sess_id(sess_id);
        }

        sm.next_sess_id = 5;
        assert_eq!(sm.get_next_sess_id(), 8);
        assert_eq!(sm.get_next_sess_id(), 9);
    }

    /// The next exchange ID is seeded at random on first use, then counts up,
    /// skipping 0 and the IDs of exchanges the peer initiated (ours are ours to
    /// reuse: they live in a different ID space).
    #[test]
    fn next_exch_id_is_seeded_then_skips_responder_exchanges() {
        let crypto = test_only_crypto();
        let mut sm = Sessions::new();

        assert_eq!(sm.next_exch_id, 0);
        let first = unwrap!(sm.get_next_exch_id(&crypto));
        assert_ne!(first, 0);
        let second = unwrap!(sm.get_next_exch_id(&crypto));
        assert_eq!(second, if first == u16::MAX { 1 } else { first + 1 });

        let sess = unwrap!(sm.add(0, false, Address::default(), None));
        unwrap!(sess.add_exch(100, Role::Responder(Default::default())));
        unwrap!(sess.add_exch(101, Role::Initiator(Default::default())));

        sm.next_exch_id = 100;
        assert_eq!(unwrap!(sm.get_next_exch_id(&crypto)), 101);

        sm.next_exch_id = u16::MAX;
        assert_eq!(unwrap!(sm.get_next_exch_id(&crypto)), u16::MAX);
        assert_eq!(unwrap!(sm.get_next_exch_id(&crypto)), 1);
    }

    /// The peer is idle until we hear from it, and active for its active
    /// threshold after that: messages to it are paced by its idle interval,
    /// respectively by its active one.
    #[test]
    fn peer_retry_interval_follows_peer_activity() {
        let mut sess = Session::new(1, 0, false, Address::default(), None, 300, 15_000, 60_000);

        assert!(!sess.is_peer_active());
        assert_eq!(sess.peer_retry_interval_ms(), 15_000);

        sess.mark_peer_active(Instant::now());
        assert!(sess.is_peer_active());
        assert_eq!(sess.peer_retry_interval_ms(), 300);

        // The active threshold elapses.
        let mut sess = Session::new(1, 0, false, Address::default(), None, 300, 15_000, 1);
        sess.mark_peer_active(Instant::now());
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(!sess.is_peer_active());
        assert_eq!(sess.peer_retry_interval_ms(), 15_000);
    }

    /// A message received from the peer - even one that is then rejected for
    /// having nowhere to go - shows it is awake; a duplicate does not count.
    #[test]
    fn post_recv_marks_the_peer_active() {
        use crate::sc::{self, PROTO_ID_SECURE_CHANNEL};

        let mut sess = Session::new(1, 0, false, Address::default(), None, 300, 5000, 4000);

        let mut rx = PacketHdr::new();
        rx.plain.ctr = 1;
        rx.proto.exch_id = 7;
        rx.proto.proto_id = PROTO_ID_SECURE_CHANNEL;
        rx.proto.proto_opcode = sc::OpCode::StatusReport as u8;

        assert!(!sess.is_peer_active());
        assert!(matches!(
            sess.post_recv(&Address::default(), &rx),
            Err(RxError::NoExchange)
        ));
        assert!(sess.is_peer_active());

        sess.peer_active_until = Instant::MIN;
        assert!(matches!(
            sess.post_recv(&Address::default(), &rx),
            Err(RxError::Duplicate)
        ));
        assert!(!sess.is_peer_active());
    }

    /// The peer's advertised session parameters are taken while in range;
    /// zero, and intervals above one hour, are ignored.
    #[test]
    fn peer_session_params_out_of_range_are_ignored() {
        let mut sess = Session::new(1, 0, false, Address::default(), None, 300, 5000, 4000);

        let peer_params = |sess: &Session| {
            (
                sess.get_peer_active_interval_ms(),
                sess.get_peer_idle_interval_ms(),
                sess.get_peer_active_threshold_ms(),
            )
        };
        let params = |sai, sii, sat| SessionParameters {
            sai,
            sii,
            sat,
            ..Default::default()
        };

        sess.set_peer_session_params(&params(Some(700), Some(9000), Some(6000)));
        assert_eq!(peer_params(&sess), (700, 9000, 6000));

        sess.set_peer_session_params(&params(None, None, None));
        assert_eq!(peer_params(&sess), (700, 9000, 6000));

        sess.set_peer_session_params(&params(Some(0), Some(0), Some(0)));
        assert_eq!(peer_params(&sess), (700, 9000, 6000));

        sess.set_peer_session_params(&params(Some(3_600_001), Some(u32::MAX), None));
        assert_eq!(peer_params(&sess), (700, 9000, 6000));

        sess.set_peer_session_params(&params(Some(3_600_000), Some(3_600_000), None));
        assert_eq!(peer_params(&sess), (3_600_000, 3_600_000, 6000));
    }

    /// Only an unpromoted PASE session can take on a fabric, and only once.
    #[test]
    fn upgrade_fabric_idx_only_once_from_pase() {
        let mut sess = Session::new(1, 0, false, Address::default(), None, 300, 5000, 4000);

        sess.mode = SessionMode::Pase { fab_idx: 0 };
        unwrap!(sess.upgrade_fabric_idx(fab(3)));
        assert_eq!(sess.get_local_fabric_idx(), 3);
        assert_eq!(
            unwrap!(sess.upgrade_fabric_idx(fab(4)).err()).code(),
            TransportErrorCode::InvalidState
        );
        assert_eq!(sess.get_local_fabric_idx(), 3);

        sess.mode = SessionMode::Case {
            fab_idx: fab(1),
            cat_ids: Default::default(),
        };
        assert_eq!(
            unwrap!(sess.upgrade_fabric_idx(fab(2)).err()).code(),
            TransportErrorCode::InvalidState
        );
        assert_eq!(sess.get_local_fabric_idx(), 1);

        sess.mode = SessionMode::PlainText;
        assert_eq!(
            unwrap!(sess.upgrade_fabric_idx(fab(2)).err()).code(),
            TransportErrorCode::InvalidState
        );
        assert_eq!(sess.get_local_fabric_idx(), 0);
    }

    /// What each session mode exposes: encryption, fabric, key material and
    /// the attestation challenge.
    #[test]
    fn session_mode_accessors() {
        let mut sess = Session::new(
            1,
            0,
            false,
            Address::default(),
            Some(0xdead_beef),
            300,
            5000,
            4000,
        );
        assert_eq!(sess.get_peer_node_id(), Some(0xdead_beef));

        assert!(!sess.is_encrypted());
        assert_eq!(sess.get_local_fabric_idx(), 0);
        assert!(sess.get_enc_key().is_none());
        assert!(sess.get_dec_key().is_none());
        assert!(sess.get_att_challenge().is_none());

        sess.mode = SessionMode::Pase { fab_idx: 0 };
        assert!(sess.is_encrypted());
        assert_eq!(sess.get_local_fabric_idx(), 0);
        assert!(sess.get_enc_key().is_some());
        assert!(sess.get_dec_key().is_some());
        assert!(sess.get_att_challenge().is_some());

        sess.mode = SessionMode::Case {
            fab_idx: fab(2),
            cat_ids: Default::default(),
        };
        assert!(sess.is_encrypted());
        assert_eq!(sess.get_local_fabric_idx(), 2);
        assert!(sess.get_enc_key().is_some());
        assert!(sess.get_att_challenge().is_some());
        #[cfg(feature = "case-resumption")]
        assert!(sess.get_shared_secret().is_some());

        sess.mode = SessionMode::Group {
            fab_idx: fab(1),
            group_id: 0x1234,
        };
        assert!(sess.is_encrypted());
        assert_eq!(sess.get_local_fabric_idx(), 1);
        assert!(sess.get_enc_key().is_some());
        assert!(sess.get_att_challenge().is_none());
        #[cfg(feature = "case-resumption")]
        assert!(sess.get_shared_secret().is_none());
    }

    /// An unsecured session we initiated (e.g. for an ICD Check-In) accepts only
    /// replies that echo our ephemeral initiator node ID. A peer-initiated
    /// message from the same address - a `CASESigma1` with a source but no
    /// destination node ID - must not be matched to it, so that the peer gets a
    /// responder session of its own instead of a Sigma2 sent under our
    /// initiator identity (which it would never deliver to its CASE initiator).
    #[test]
    fn initiated_unsecured_session_ignores_peer_initiated_messages() {
        let peer = udp(5540);

        let mut sess = Session::new(1, 0, false, peer, None, 300, 5000, 4000);
        sess.set_local_nodeid(0x1122_3344_5566_7788);

        let mut rx_plain = PlainHdr::new();
        rx_plain.sess_id = 0;

        // Peer-initiated first message: source set, no destination.
        rx_plain.set_src_nodeid(Some(0xaabb));
        assert!(!sess.is_for_rx(&peer, &rx_plain));

        // Neither ID set at all (also peer-initiated).
        rx_plain.set_src_nodeid(None);
        assert!(!sess.is_for_rx(&peer, &rx_plain));

        // A reply echoing our ephemeral ID is ours.
        rx_plain.set_src_nodeid(Some(0xaabb));
        rx_plain.set_dst_unicast_nodeid(Some(0x1122_3344_5566_7788));
        assert!(sess.is_for_rx(&peer, &rx_plain));

        // A reply echoing somebody else's ID belongs to another session.
        rx_plain.set_dst_unicast_nodeid(Some(0x9999));
        assert!(!sess.is_for_rx(&peer, &rx_plain));

        // A responder-side unsecured session (no local node ID) still matches
        // the peer's messages without a destination node ID.
        let sess = Session::new(2, 0, false, peer, Some(0xaabb), 300, 5000, 4000);
        rx_plain.set_dst_unicast_nodeid(None);
        assert!(sess.is_for_rx(&peer, &rx_plain));

        // But not the peer's reply on an unsecured session we initiated to it
        // (e.g. its `CASESigma2`): that one has a destination, and no source.
        rx_plain.set_src_nodeid(None);
        rx_plain.set_dst_unicast_nodeid(Some(0x1122_3344_5566_7788));
        assert!(!sess.is_for_rx(&peer, &rx_plain));
    }

    /// A peer may send the messages of one unsecured session from different UDP
    /// addresses; the session is identified by the initiator's ephemeral node ID.
    #[test]
    fn unsecured_session_matches_peer_on_any_udp_address() {
        const INITIATOR: u64 = 0x3a84_2023_1e3a_d91f;

        let mut rx_plain = PlainHdr::new();
        rx_plain.set_src_nodeid(Some(INITIATOR));

        // We are the responder.
        let sess = Session::new(1, 0, false, udp(5540), Some(INITIATOR), 300, 5000, 4000);
        assert!(sess.is_for_rx(&udp(5541), &rx_plain));
        assert!(!sess.is_for_rx(&tcp(5540), &rx_plain));

        rx_plain.set_src_nodeid(Some(INITIATOR + 1));
        assert!(!sess.is_for_rx(&udp(5541), &rx_plain));

        // Without the initiator's node ID only the address is left.
        let sess = Session::new(2, 0, false, udp(5540), None, 300, 5000, 4000);
        assert!(sess.is_for_rx(&udp(5540), &rx_plain));
        assert!(!sess.is_for_rx(&udp(5541), &rx_plain));

        // We are the initiator.
        let mut sess = Session::new(3, 0, false, udp(5540), None, 300, 5000, 4000);
        sess.set_local_nodeid(INITIATOR);
        rx_plain.set_src_nodeid(None);
        rx_plain.set_dst_unicast_nodeid(Some(INITIATOR));
        assert!(sess.is_for_rx(&udp(5541), &rx_plain));
        assert!(!sess.is_for_rx(&tcp(5540), &rx_plain));
    }

    /// A CASE / PASE session is identified by its local session ID, whatever
    /// UDP address the peer sends from. A TCP session stays with its connection.
    #[test]
    fn encrypted_session_matches_peer_on_any_udp_address() {
        let mut sess = Session::new(1, 0, false, udp(5540), None, 300, 5000, 4000);
        sess.mode = SessionMode::Case {
            fab_idx: fab(1),
            cat_ids: Default::default(),
        };
        sess.set_local_sess_id(5);

        let mut rx_plain = PlainHdr::new();
        rx_plain.sess_id = 5;
        assert!(sess.is_for_rx(&udp(5541), &rx_plain));
        assert!(!sess.is_for_rx(&tcp(5540), &rx_plain));

        sess.peer_addr = tcp(5540);
        assert!(sess.is_for_rx(&tcp(5540), &rx_plain));
        assert!(!sess.is_for_rx(&tcp(5541), &rx_plain));
        assert!(!sess.is_for_rx(&udp(5540), &rx_plain));

        rx_plain.sess_id = 6;
        assert!(!sess.is_for_rx(&tcp(5540), &rx_plain));
    }

    /// A privacy-encoded group message: its header is revealed with the
    /// privacy key of the group key that decrypts it, and it is only taken for
    /// the group its revealed header names.
    #[cfg(feature = "groups")]
    #[test]
    fn privacy_encoded_group_message_is_revealed_and_decrypted() {
        use crate::crypto::CanonAeadKeyRef;

        const OP_KEY: CanonAeadKeyRef = CanonAeadKeyRef::new(&[7; 16]);
        const OTHER_KEY: CanonAeadKeyRef = CanonAeadKeyRef::new(&[8; 16]);
        const SRC: u64 = 0x0102_0304_0506_0708;
        const CTR: u32 = 0x0123_4567;
        const GROUP: u16 = 0x0101;
        const PAYLOAD: &[u8] = b"hello";

        let mut hdr = PacketHdr::new();
        hdr.plain.sess_id = 0x4242;
        hdr.plain.ctr = CTR;
        hdr.plain.set_group_session(true);
        hdr.plain.set_privacy(true);
        hdr.plain.set_src_nodeid(Some(SRC));
        hdr.plain.set_dst_groupcast_nodeid(Some(GROUP));
        hdr.proto.exch_id = 7;
        hdr.proto.proto_opcode = 8;

        let mut wire = [0u8; PacketHdr::HDR_RESERVE + PAYLOAD.len() + PacketHdr::TAIL_RESERVE];
        let mut wb = WriteBuf::new_with(&mut wire, PacketHdr::HDR_RESERVE, PacketHdr::HDR_RESERVE);
        unwrap!(wb.append(PAYLOAD));
        unwrap!(hdr.encode(test_only_crypto(), Some(OP_KEY), SRC, &mut wb));
        let (start, end) = (wb.get_start(), wb.get_tail());

        let mut privacy_key = AEAD_KEY_ZEROED;
        unwrap!(privacy::derive_privacy_key(
            test_only_crypto(),
            OP_KEY,
            &mut privacy_key
        ));
        unwrap!(privacy::apply(
            test_only_crypto(),
            privacy_key.reference(),
            &mut wire[start..end]
        ));
        let msg = &wire[start..end];

        let mut packet = Packet::<1280>::new();
        unwrap!(packet.buf.extend_from_slice(msg));
        unwrap!(packet
            .header
            .plain
            .decode(&mut ParseBuf::new(&mut packet.buf[..])));
        assert_ne!(packet.header.plain.get_src_nodeid(), Some(SRC));

        let for_group =
            |group| move |plain: &PlainHdr| plain.get_dst_groupcast_nodeid() == Some(group);

        assert!(Sessions::try_group_decrypt(
            test_only_crypto(),
            &mut packet,
            msg,
            OTHER_KEY,
            for_group(GROUP)
        )
        .is_none());
        assert!(Sessions::try_group_decrypt(
            test_only_crypto(),
            &mut packet,
            msg,
            OP_KEY,
            for_group(GROUP + 1)
        )
        .is_none());

        let (payload_start, payload_end) = unwrap!(Sessions::try_group_decrypt(
            test_only_crypto(),
            &mut packet,
            msg,
            OP_KEY,
            for_group(GROUP)
        ));
        assert_eq!(packet.header.plain.get_src_nodeid(), Some(SRC));
        assert_eq!(packet.header.plain.ctr, CTR);
        assert_eq!(packet.header.proto.exch_id, 7);
        assert_eq!(&packet.buf[payload_start..payload_end], PAYLOAD);
    }

    /// Group session IDs come from the group key, so a group session must only
    /// take group messages from its own address. In particular, the session we
    /// send group messages on (whose peer is the multicast address) must not take
    /// the group messages of other members.
    #[test]
    fn group_sessions_keep_to_their_address() {
        use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

        const GROUP_SESS_ID: u16 = 0x4242;
        const MEMBER: u64 = 0x77;

        let group = SessionMode::Group {
            fab_idx: fab(1),
            group_id: 1,
        };

        let mut rx_plain = PlainHdr::new();
        rx_plain.sess_id = GROUP_SESS_ID;
        rx_plain.set_group_session(true);
        rx_plain.set_src_nodeid(Some(MEMBER));

        let mcast = Address::Udp(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xff35, 0x40, 0xfd00, 0, 0, 0, 0, 1),
            5540,
            0,
            0,
        )));
        let mut tx = Session::new(1, 0, false, mcast, None, 300, 5000, 4000);
        tx.mode = group.clone();
        tx.local_sess_id = GROUP_SESS_ID;
        tx.set_local_nodeid(0x11);
        assert!(!tx.is_for_rx(&udp(5540), &rx_plain));

        let mut rx = Session::new(2, 0, false, udp(5540), Some(MEMBER), 300, 5000, 4000);
        rx.mode = group;
        rx.local_sess_id = GROUP_SESS_ID;
        assert!(rx.is_for_rx(&udp(5540), &rx_plain));
        assert!(!rx.is_for_rx(&udp(5541), &rx_plain));

        // A unicast session whose local session ID collides with the group one
        // takes the unicast messages, and only those.
        let mut unicast = Session::new(3, 0, false, udp(5540), None, 300, 5000, 4000);
        unicast.mode = SessionMode::Pase { fab_idx: 0 };
        unicast.local_sess_id = GROUP_SESS_ID;
        assert!(!unicast.is_for_rx(&udp(5540), &rx_plain));

        rx_plain.set_group_session(false);
        assert!(unicast.is_for_rx(&udp(5540), &rx_plain));
        assert!(!rx.is_for_rx(&udp(5540), &rx_plain));
    }

    /// Replies follow the peer to the address it last sent from, but a replayed
    /// message does not redirect them.
    #[test]
    fn post_recv_follows_peer_address_of_fresh_messages() {
        use crate::sc::{self, PROTO_ID_SECURE_CHANNEL};

        let mut sess = Session::new(1, 0, false, udp(5540), Some(0xaabb), 300, 5000, 4000);

        let mut rx = PacketHdr::new();
        rx.plain.ctr = 1;
        rx.proto.exch_id = 7;
        rx.proto.proto_id = PROTO_ID_SECURE_CHANNEL;
        rx.proto.proto_opcode = sc::OpCode::PBKDFParamRequest as u8;
        rx.proto.set_initiator();
        rx.proto.set_reliable();

        assert!(unwrap!(sess.post_recv(&udp(5541), &rx)));
        assert_eq!(sess.get_peer_addr(), udp(5541));

        assert!(matches!(
            sess.post_recv(&udp(5542), &rx),
            Err(RxError::Duplicate)
        ));
        assert_eq!(sess.get_peer_addr(), udp(5541));
    }

    /// A reserved slot is invisible to receive matching until it is completed;
    /// dropping the reservation without completing it frees the slot.
    #[test]
    fn reserved_session_lifecycle() {
        use crate::crypto::CanonAeadKeyRef;

        const KEY: CanonAeadKeyRef = CanonAeadKeyRef::new(&[1; 16]);

        let transport = Transport::new(None);
        let crypto = test_only_crypto();

        let mut reserved = unwrap!(ReservedSession::reserve_now(&transport, &crypto));
        let id = reserved.id;

        let mut rx_plain = PlainHdr::new();
        rx_plain.sess_id = 0;

        transport.with_sessions(|sessions| {
            let sess = unwrap!(sessions.get(id));
            assert!(sess.is_reserved());
            assert!(!sess.is_for_rx(&Address::default(), &rx_plain));
        });

        unwrap!(reserved.update(
            0x11,
            0x22,
            0x1234,
            0x5678,
            udp(5540),
            SessionMode::Pase { fab_idx: 0 },
            Some(KEY),
            Some(KEY),
            None,
            None,
        ));

        // Still reserved until completed.
        transport.with_sessions(|sessions| {
            assert!(unwrap!(sessions.get(id)).is_reserved());
        });

        reserved.complete();

        transport.with_sessions(|sessions| {
            let sess = unwrap!(sessions.get(id));
            assert!(!sess.is_reserved());
            assert!(sess.is_encrypted());
            assert_eq!(sess.get_peer_node_id(), Some(0x22));
            assert_eq!(sess.get_peer_sess_id(), 0x1234);
            assert_eq!(sess.get_local_sess_id(), 0x5678);
            assert_eq!(sess.get_peer_addr(), udp(5540));
            assert_eq!(unwrap!(sess.get_enc_key()).access(), KEY.access());
        });

        let abandoned = unwrap!(ReservedSession::reserve_now(&transport, &crypto));
        let abandoned_id = abandoned.id;
        drop(abandoned);

        transport.with_sessions(|sessions| {
            assert!(sessions.get(abandoned_id).is_none());
            assert!(sessions.get(id).is_some());
        });
    }

    /// Exchange slots: up to `MAX_EXCHANGES`, freed slots are reused, and a
    /// slot with MRP work still pending is only marked dropped.
    #[test]
    fn add_exch_reuses_freed_slots() {
        let mut sess = Session::new(1, 0, false, Address::default(), None, 300, 5000, 4000);

        for i in 0..MAX_EXCHANGES {
            assert_eq!(
                sess.add_exch(i as u16, Role::Initiator(Default::default())),
                Some(i)
            );
        }
        assert!(sess
            .add_exch(99, Role::Initiator(Default::default()))
            .is_none());

        assert!(sess.remove_exch(2));
        assert!(sess.exchanges[2].is_none());
        assert_eq!(
            sess.add_exch(100, Role::Responder(Default::default())),
            Some(2)
        );

        // An exchange that still owes an ACK is marked dropped, not removed.
        let mut rx_proto = ProtoHdr::new();
        rx_proto.set_reliable();
        unwrap!(unwrap!(sess.exchanges[2].as_mut()).post_recv(&PlainHdr::new(), &rx_proto));
        assert!(!sess.remove_exch(2));
        let exch = unwrap!(sess.exchanges[2].as_ref());
        assert!(exch.role.is_dropped_state());
        assert_eq!(exch.exch_id, 100);
    }

    /// Receiving on a session: a message from an initiator opens a responder
    /// exchange, the same counter again is a duplicate, and messages that
    /// cannot open an exchange (non-initiator, standalone ACK, expired session)
    /// are refused with the matching error.
    #[test]
    fn post_recv_opens_exchange_for_initiator_only() {
        use crate::sc::{self, PROTO_ID_SECURE_CHANNEL};

        let mut sess = Session::new(1, 0, false, Address::default(), None, 300, 5000, 4000);

        let mut rx = PacketHdr::new();
        rx.plain.ctr = 1;
        rx.proto.exch_id = 7;
        rx.proto.proto_id = PROTO_ID_SECURE_CHANNEL;
        rx.proto.proto_opcode = sc::OpCode::PBKDFParamRequest as u8;
        rx.proto.set_initiator();
        rx.proto.set_reliable();

        assert!(unwrap!(sess.post_recv(&Address::default(), &rx)));
        let exch = unwrap!(sess.exchanges[0].as_ref());
        assert_eq!(exch.exch_id, 7);
        assert!(matches!(exch.role, Role::Responder(_)));
        assert!(exch.mrp.is_ack_pending());

        // The same counter again is a duplicate ...
        assert!(matches!(
            sess.post_recv(&Address::default(), &rx),
            Err(RxError::Duplicate)
        ));

        // ... a new counter on the same exchange joins it.
        rx.plain.ctr = 2;
        assert!(!unwrap!(sess.post_recv(&Address::default(), &rx)));
        assert_eq!(sess.exchanges.len(), 1);

        // A responder-flagged message for an unknown exchange has nowhere to go.
        rx.plain.ctr = 3;
        rx.proto.exch_id = 8;
        rx.proto.unset_initiator();
        assert!(matches!(
            sess.post_recv(&Address::default(), &rx),
            Err(RxError::NoExchange)
        ));

        // Nor does a standalone ACK, even from an initiator.
        rx.plain.ctr = 4;
        rx.proto.set_initiator();
        rx.proto.proto_opcode = sc::OpCode::MRPStandAloneAck as u8;
        assert!(matches!(
            sess.post_recv(&Address::default(), &rx),
            Err(RxError::NoExchange)
        ));

        // An expired session refuses new exchanges but keeps serving old ones.
        sess.state = SessionState::Expired;
        rx.plain.ctr = 5;
        rx.proto.proto_opcode = sc::OpCode::PBKDFParamRequest as u8;
        assert!(matches!(
            sess.post_recv(&Address::default(), &rx),
            Err(RxError::NoSession)
        ));
        rx.plain.ctr = 6;
        rx.proto.exch_id = 7;
        assert!(!unwrap!(sess.post_recv(&Address::default(), &rx)));
    }

    /// A CASE session whose peer stops acknowledging becomes defunct rather than
    /// expired: it is no longer picked for new exchanges of ours, but it still
    /// accepts the peer's, and the first fresh message from the peer revives it.
    /// A duplicate does not.
    #[test]
    fn defunct_session_is_revived_by_the_peer() {
        use crate::exchange::InitiatorState;
        use crate::im::{self, PROTO_ID_INTERACTION_MODEL};
        use crate::sc::{self, PROTO_ID_SECURE_CHANNEL};

        let fab_idx = unwrap!(NonZeroU8::new(1));

        let mut sm = Sessions::new();
        let id = add_for_node(&mut sm, fab_idx, 0x22);

        let sess = unwrap!(sm.get(id));

        // A first message from the peer, so that its counter is known.
        let mut rx = PacketHdr::new();
        rx.plain.ctr = 1;
        rx.proto.exch_id = 7;
        rx.proto.proto_id = PROTO_ID_SECURE_CHANNEL;
        rx.proto.proto_opcode = sc::OpCode::StatusReport as u8;
        assert!(matches!(
            sess.post_recv(&Address::default(), &rx),
            Err(RxError::NoExchange)
        ));

        // One of our messages runs out of retransmissions.
        unwrap!(sess.add_exch(2, Role::Initiator(InitiatorState::Owned)));

        let mut tx = PacketHdr::new();
        tx.proto.set_reliable();

        let err = unwrap!((0..10).find_map(|_| sess.pre_send(Some(0), &mut tx).err()));
        assert_eq!(err.code(), TransportErrorCode::TxTimeout);
        assert!(sess.is_defunct());
        assert!(!sess.is_expired());

        // Our next exchange with the peer will not use the session.
        assert!(sm.get_for_node(fab_idx, 0x22).is_none());

        // A duplicate does not show that the peer still has the session...
        let sess = unwrap!(sm.get(id));
        assert!(matches!(
            sess.post_recv(&Address::default(), &rx),
            Err(RxError::Duplicate)
        ));
        assert!(sess.is_defunct());

        // ...a fresh message does: it opens its exchange, and revives the session.
        rx.plain.ctr = 2;
        rx.proto.exch_id = 8;
        rx.proto.proto_id = PROTO_ID_INTERACTION_MODEL;
        rx.proto.proto_opcode = im::OpCode::ReadRequest as u8;
        rx.proto.set_initiator();
        rx.proto.set_reliable();
        assert!(unwrap!(sess.post_recv(&Address::default(), &rx)));
        assert!(!sess.is_defunct());

        assert_eq!(unwrap!(sm.get_for_node(fab_idx, 0x22)).id, id);
    }

    /// Sending stamps the plain header per session mode: plaintext sessions
    /// carry both node IDs, encrypted ones neither; the counter advances per
    /// message; and a reliable transport strips the R flag.
    #[test]
    fn pre_send_stamps_plain_header_per_mode() {
        use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

        let mut sess = Session::new(1, 100, false, udp(5540), Some(0x22), 300, 5000, 4000);
        sess.set_local_nodeid(0x11);

        let mut tx = PacketHdr::new();
        tx.proto.set_reliable();

        let (addr, retransmission) = unwrap!(sess.pre_send(None, &mut tx));
        assert_eq!(addr, udp(5540));
        assert!(!retransmission);
        assert_eq!(tx.plain.sess_id, 0);
        assert_eq!(tx.plain.ctr, 100);
        assert_eq!(tx.plain.get_src_nodeid(), Some(0x11));
        assert_eq!(tx.plain.get_dst_unicast_nodeid(), Some(0x22));
        assert!(tx.proto.is_reliable());

        unwrap!(sess.pre_send(None, &mut tx));
        assert_eq!(tx.plain.ctr, 101);

        sess.mode = SessionMode::Pase { fab_idx: 0 };
        sess.peer_sess_id = 0x1234;
        unwrap!(sess.pre_send(None, &mut tx));
        assert_eq!(tx.plain.sess_id, 0x1234);
        assert_eq!(tx.plain.ctr, 102);
        assert!(tx.plain.get_src_nodeid().is_none());
        assert!(tx.plain.get_dst_unicast_nodeid().is_none());
        assert!(tx.proto.is_reliable());

        // TCP is reliable on its own: no MRP flags go out.
        sess.peer_addr = Address::Tcp(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            5540,
            0,
            0,
        )));
        tx.proto.set_ack(Some(50));
        let (addr, _) = unwrap!(sess.pre_send(None, &mut tx));
        assert!(addr.is_tcp());
        assert!(!tx.proto.is_reliable());
        assert!(tx.proto.get_ack().is_none());
    }

    /// A queued message is numbered when it is sent, so that a message sent right away
    /// in the meantime - a standalone ack from the transport loop, say - does not leave
    /// ahead of it with a higher counter. Its retransmission entry gets the counter too,
    /// and a retransmission reuses it.
    #[test]
    fn queued_message_is_numbered_when_sent() {
        use crate::exchange::InitiatorState;

        let mut sess = Session::new(1, 100, false, udp(5540), Some(0x22), 300, 5000, 4000);
        sess.set_local_nodeid(0x11);
        unwrap!(sess.add_exch(2, Role::Initiator(InitiatorState::Owned)));

        // A reliable message is queued: no counter yet, but its retransmission is armed
        let mut msg = PacketHdr::new();
        msg.proto.set_reliable();
        let (_, retransmission, numbered) = unwrap!(sess.pre_send_queued(Some(0), &mut msg));
        assert!(!retransmission);
        assert!(!numbered);
        let exch = unwrap!(sess.exchanges[0].as_ref());
        assert_eq!(unwrap!(exch.mrp.retrans.as_ref()).get_msg_ctr(), None);

        // A standalone ack is sent before it, and takes the next counter
        let mut ack = PacketHdr::new();
        unwrap!(sess.pre_send(None, &mut ack));
        assert_eq!(ack.plain.ctr, 100);

        // The queued message is numbered when it is sent: after the ack
        sess.assign_msg_ctr(Some(0), &mut msg);
        assert_eq!(msg.plain.ctr, 101);
        let exch = unwrap!(sess.exchanges[0].as_ref());
        assert_eq!(unwrap!(exch.mrp.retrans.as_ref()).get_msg_ctr(), Some(101));

        // Its retransmission reuses the counter
        let mut retrans = PacketHdr::new();
        retrans.proto.set_reliable();
        let (_, retransmission, numbered) = unwrap!(sess.pre_send_queued(Some(0), &mut retrans));
        assert!(retransmission);
        assert!(numbered);
        assert_eq!(retrans.plain.ctr, 101);
    }

    /// A duplicate of the peer's message needs a standalone ack until our reply
    /// acknowledges it, and again once the peer has acknowledged the reply; not while
    /// the reply waits to be retransmitted.
    #[test]
    fn duplicate_needs_no_ack_while_the_reply_acks_it() {
        use crate::sc::{self, PROTO_ID_SECURE_CHANNEL};

        let mut sess = Session::new(
            1,
            100,
            false,
            Address::default(),
            Some(0x22),
            300,
            5000,
            4000,
        );
        sess.set_local_nodeid(0x11);

        let mut rx = PacketHdr::new();
        rx.plain.ctr = 1;
        rx.proto.exch_id = 7;
        rx.proto.proto_id = PROTO_ID_SECURE_CHANNEL;
        rx.proto.proto_opcode = sc::OpCode::CASESigma1 as u8;
        rx.proto.set_initiator();
        rx.proto.set_reliable();
        assert!(unwrap!(sess.post_recv(&Address::default(), &rx)));

        // No reply yet
        assert!(sess.needs_dup_ack(&rx));

        // The reply acknowledges the message, and waits to be retransmitted
        let mut reply = PacketHdr::new();
        reply.proto.set_reliable();
        unwrap!(sess.pre_send_queued(Some(0), &mut reply));
        assert_eq!(reply.proto.get_ack(), Some(1));
        assert!(!sess.needs_dup_ack(&rx));
        sess.assign_msg_ctr(Some(0), &mut reply);

        // The peer acknowledges the reply
        let mut ack = PacketHdr::new();
        ack.plain.ctr = 2;
        ack.proto.exch_id = 7;
        ack.proto.proto_id = PROTO_ID_SECURE_CHANNEL;
        ack.proto.proto_opcode = sc::OpCode::MRPStandAloneAck as u8;
        ack.proto.set_initiator();
        ack.proto.set_ack(Some(reply.plain.ctr));
        unwrap!(sess.post_recv(&Address::default(), &ack));
        assert!(sess.needs_dup_ack(&rx));
    }

    #[test]
    fn retrans_delay_adds_the_own_fast_poll_interval_unscaled() {
        use crate::exchange::InitiatorState;

        let mut sess = Session::new(1, 100, false, udp(5540), Some(0x22), 300, 5000, 4000);
        sess.set_local_nodeid(0x11);
        sess.mark_peer_active(Instant::now());
        unwrap!(sess.add_exch(2, Role::Initiator(InitiatorState::Owned)));

        let mut tx = PacketHdr::new();
        tx.proto.set_reliable();
        unwrap!(sess.pre_send(Some(0), &mut tx));

        let exch = unwrap!(sess.exchanges[0].as_mut());

        assert_eq!(exch.retrans_delay_ms(0, 0), Some(330));
        assert_eq!(exch.retrans_delay_ms(0, 300), Some(630));
    }

    /// Sessions whose counters start at different random values pick different
    /// jitters at the same moment, and one session picks different jitters over time.
    #[test]
    fn jitter_rand_differs_between_sessions_and_over_time() {
        let now = Instant::from_ticks(1_000_000);

        let sess = |msg_ctr| Session::new(1, msg_ctr, false, udp(5540), None, 300, 5000, 4000);

        let mut seen = [false; 256];
        for msg_ctr in 0..64 {
            seen[sess(0x0123_4567 + msg_ctr * 0x9_1357).jitter_rand(now) as usize] = true;
        }
        assert!(seen.iter().filter(|seen| **seen).count() > 48);

        let sess = sess(0x0123_4567);

        let mut seen = [false; 256];
        for tick in 0..64 {
            let now = Instant::from_ticks(1_000_000 + tick * 37);
            seen[sess.jitter_rand(now) as usize] = true;
        }
        assert!(seen.iter().filter(|seen| **seen).count() > 48);
    }
}
