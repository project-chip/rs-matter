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

use core::fmt::{self, Display};
use core::num::NonZeroU8;
use core::pin::pin;

use either::Either as EitherIo;

use crate::bdx::{self, PROTO_ID_BDX};
use crate::crypto::Crypto;
use crate::dm::{NodeId, TransactionId};
use crate::error::{RxError, TransportError, TransportErrorCode};
use crate::im::{self, PROTO_ID_INTERACTION_MODEL};
use crate::sc::{self, PROTO_ID_SECURE_CHANNEL};
use crate::session::Sessions;
use crate::utils::futures::{select, select3, Either, Either3};
use crate::utils::storage::{Vec, WriteBuf};
use crate::utils::timers::{Duration, Instant, Timer};
use crate::{Transport, TransportHost, TxPayloadState};

use super::mrp::ReliableMessage;
use super::network;
use super::network::mdns::MAX_RESOLVE_CANDIDATES;
use super::packet::PacketHdr;
use super::plain_hdr::PlainHdr;
use super::proto_hdr::ProtoHdr;
use super::session::{Session, SessionMode};
use super::{Acceptor, PacketAccess, MAX_RX_BUF_SIZE, MAX_TX_BUF_SIZE};

/// Minimum buffer which should be allocated by user code that wants to pull RX messages via `Exchange::recv_into`
///
/// Tracks `IM_BUFFER_SIZE` (`MAX_RX_BUF_SIZE`), scaling automatically with `large-buffers-*`.
pub const MAX_EXCHANGE_RX_BUF_SIZE: usize = crate::dm::IM_BUFFER_SIZE;

const _: () = core::assert!(MAX_EXCHANGE_RX_BUF_SIZE == MAX_RX_BUF_SIZE);

/// Maximum buffer which should be allocated and used by user code that wants to send messages via `Exchange::send`
///
/// Mirrors `MAX_TX_BUF_SIZE` with respect to the `large-buffers-*` features. Only a TCP
/// exchange sends that much; see `Exchange::max_tx_payload_size` for the limit of an exchange.
pub const MAX_EXCHANGE_TX_BUF_SIZE: usize =
    MAX_TX_BUF_SIZE - PacketHdr::HDR_RESERVE - PacketHdr::TAIL_RESERVE;

/// How long `Exchange::flush` waits once the messages are handed to the network,
/// so that a network stack running on the same executor gets to transmit them.
const FLUSH_DELAY_MS: u64 = 30;

/// A protocol payload buffer, sized to hold a full exchange RX message
/// ([`MAX_EXCHANGE_RX_BUF_SIZE`]).
///
/// This is the [`IMBuffer`](crate::dm::IMBuffer), which
/// `BdxBuffer` aliases too, so that a single
/// [`PooledBuffers`](crate::utils::storage::pooled::PooledBuffers) pool can be
/// shared across the data model and BDX.
pub type Buffer = crate::dm::IMBuffer;

/// An exchange identifier, uniquely identifying a session and an exchange within that session for a given Matter stack.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ExchangeId(u32);

impl ExchangeId {
    /// Create an identifier from the ID of a session and the index of an
    /// exchange within it.
    ///
    /// Panics if the session ID does not fit in 28 bits, or if the exchange
    /// index is not below 16.
    pub fn new(session_id: u32, exchange_index: usize) -> Self {
        if session_id > 0x0fff_ffff {
            panic!("Session ID out of range");
        }

        if exchange_index >= 16 {
            panic!("Exchange index out of range");
        }

        Self(((exchange_index as u32) << 28) | session_id)
    }

    /// The ID of the session of the exchange.
    pub fn session_id(&self) -> u32 {
        self.0 & 0x0fff_ffff
    }

    /// The index of the exchange within its session.
    pub fn exchange_index(&self) -> usize {
        (self.0 >> 28) as _
    }

    /// Get the session associated with this exchange from the given sessions store.
    ///
    /// ATTENTION: This method will panic if the session is not found in the store, so make sure to only call it when you are sure the session exists.
    pub fn session<'a>(&self, sessions: &'a mut Sessions) -> &'a mut Session {
        unwrap!(sessions.get(self.session_id()))
    }

    /// Run `f` with the sessions of `transport`, or fail with [`TransportErrorCode::NoSession`]
    /// if the session of the exchange no longer exists.
    pub(crate) fn with_sessions<F, T>(
        &self,
        transport: &Transport,
        f: F,
    ) -> Result<T, TransportError>
    where
        F: FnOnce(&mut Sessions) -> Result<T, TransportError>,
    {
        transport.with_sessions(|sessions| {
            if sessions.get(self.session_id()).is_some() {
                f(sessions)
            } else {
                warn!("Exchange {}: No session", self);
                Err(TransportError::from(TransportErrorCode::NoSession))
            }
        })
    }

    /// Fail with [`TransportErrorCode::NoSession`] if the session of the exchange no longer exists.
    #[inline(never)]
    pub(crate) fn check_session(&self, transport: &Transport) -> Result<(), TransportError> {
        self.with_sessions(transport, |_| Ok(()))
    }

    /// Whether this exchange runs over a transport that carries large messages, i.e. TCP.
    pub(crate) fn supports_large_payload(
        &self,
        transport: &Transport,
    ) -> Result<bool, TransportError> {
        self.with_sessions(transport, |sessions| {
            Ok(self.session(sessions).supports_large_payload())
        })
    }

    /// The largest application payload of one message on this exchange.
    pub(crate) fn max_tx_payload_size(
        &self,
        transport: &Transport,
    ) -> Result<usize, TransportError> {
        self.with_sessions(transport, |sessions| {
            Ok(self.session(sessions).max_tx_payload_size())
        })
    }

    /// Get the exchange state associated with this exchange from the given sessions store.
    pub(crate) fn exch<'a>(&self, session: &'a mut Session) -> &'a mut ExchangeState {
        unwrap!(session.exchanges[self.exchange_index()].as_mut())
    }

    pub(crate) fn display<'a>(&'a self, session: &'a Session) -> ExchangeIdDisplay<'a> {
        ExchangeIdDisplay { id: self, session }
    }

    pub(crate) async fn recv<'a>(
        &self,
        transport: &'a Transport,
    ) -> Result<RxMessage<'a>, TransportError> {
        self.check_no_pending_retrans(transport)?;

        // The loop below is re-entered whenever any session for this node is removed.
        // Keep a fixed deadline so repeated session churn cannot indefinitely postpone the timeout.
        let timeout_ms = self.with_sessions(transport, |sessions| {
            Ok(self.session(sessions).rx_timeout_ms(transport.sai()))
        })?;
        let deadline = unwrap!(Instant::now().checked_add(Duration::from_millis(timeout_ms)));

        loop {
            let mut recv = pin!(transport.get_if_rx(|packet| {
                if packet.buf.is_empty() {
                    false
                } else {
                    let for_us = self.with_sessions(transport, |sessions| {
                        let sess = self.session(sessions);
                        if sess.is_for_rx(&packet.peer, &packet.header.plain) {
                            let exch = self.exch(sess);

                            return Ok(exch.is_for_rx(&packet.header.proto));
                        }

                        Ok(false)
                    });

                    for_us.unwrap_or(true)
                }
            }));

            let mut session_removed = pin!(transport.wait_session_removed());

            let mut timeout = pin!(Timer::at(deadline));

            match select3(&mut recv, &mut session_removed, &mut timeout).await {
                Either3::First(mut packet) => {
                    // Taken because our session is gone: the packet is someone else's,
                    // so leave it in place.
                    self.check_session(transport)?;

                    packet.clear_on_drop(true);

                    self.check_no_pending_retrans(transport)?;

                    break Ok(RxMessage(packet));
                }
                Either3::Second(_) => {
                    // Session removed

                    // Bail out if it was ours
                    self.check_session(transport)?;

                    // If not, go back waiting for a packet
                    continue;
                }
                Either3::Third(_) => {
                    // Timeout waiting for an answer from the other peer
                    Err(TransportErrorCode::RxTimeout)?;
                }
            };
        }
    }

    /// Gets access to the TX buffer of the Matter stack for constructing a new TX message.
    /// If the TX buffer is not available, the method will wait indefinitely until it becomes available.
    ///
    /// NOTE:
    /// This is a low-level method that leaves the re-transmission logic on the shoulders of the user.
    /// Therefore, prefer using `Exchange::sender`, `Exchange::send` or `Exchange::send_with` instead.
    ///
    /// Note also that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    pub(crate) async fn init_send<'a>(
        &self,
        transport: &'a Transport,
    ) -> Result<TxMessage<'a>, TransportError> {
        self.check_session(transport)?;

        let mut packet = transport
            .get_if_tx(|packet| packet.buf.is_empty() || self.check_session(transport).is_err())
            .await;

        // Taken because our session is gone: the slot may still hold someone
        // else's unsent packet, so leave it in place.
        let max_payload_len = self.max_tx_payload_size(transport)?;

        // TODO: Resizing might be a bit expensive with large buffers
        unwrap!(packet.buf.resize_default(MAX_TX_BUF_SIZE));

        packet.clear_on_drop(true);

        Ok(TxMessage {
            exchange_id: *self,
            transport,
            packet,
            max_payload_len,
        })
    }

    /// Waits until the other side acknowledges the last message sent on this exchange,
    /// or until time for a re-transmission had come.
    ///
    /// If the last sent message was not using the MRP protocol, the method will return immediately with `TxOutcome::Done`.
    ///
    /// NOTE:
    /// This is a low-level method that leaves the re-transmission logic on the shoulders of the user.
    /// Therefore, prefer using `Exchange::sender`, `Exchange::send` or `Exchange::send_with` instead.
    ///
    /// Note also that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    pub(crate) async fn wait_tx(&self, transport: &Transport) -> Result<TxOutcome, TransportError> {
        if let Some(expired) = self.retrans_at(transport)? {
            loop {
                let mut notification = pin!(self.internal_wait_ack(transport));
                let mut session_removed = pin!(transport.wait_session_removed());
                let mut timer = pin!(Timer::at(expired));

                if !matches!(
                    select3(&mut notification, &mut session_removed, &mut timer).await,
                    Either3::Second(_)
                ) {
                    break;
                }

                // Bail out if the removed session was ours
                self.check_session(transport)?;
            }

            if self.pending_retrans(transport)? {
                Ok(TxOutcome::Retransmit)
            } else {
                Ok(TxOutcome::Done)
            }
        } else {
            Ok(TxOutcome::Done)
        }
    }

    pub(crate) async fn internal_wait_ack(
        &self,
        transport: &Transport,
    ) -> Result<(), TransportError> {
        transport
            .get_if_rx(|_| !self.pending_retrans(transport).unwrap_or(false))
            .await;

        self.check_session(transport)
    }

    /// When the last message sent on this exchange is to be retransmitted, if a
    /// retransmission is pending.
    pub(crate) fn retrans_at(
        &self,
        transport: &Transport,
    ) -> Result<Option<Instant>, TransportError> {
        let now = Instant::now();

        self.with_sessions(transport, |sessions| {
            let own_active_poll_ms = sessions.icd_fast_poll_ms;

            let sess = self.session(sessions);
            let jitter_rand = sess.jitter_rand(now);
            let exch = self.exch(sess);

            Ok(exch
                .retrans_delay_ms(jitter_rand, own_active_poll_ms)
                .map(|delay| unwrap!(now.checked_add(Duration::from_millis(delay)))))
        })
    }

    pub(crate) fn check_no_pending_retrans(
        &self,
        transport: &Transport,
    ) -> Result<(), TransportError> {
        self.with_sessions(transport, |sessions| {
            let sess = self.session(sessions);
            let exch = self.exch(sess);

            if exch.mrp.is_retrans_pending() {
                error!("Exchange {}: Retransmission pending", self.display(sess));
                Err(TransportErrorCode::InvalidState)?;
            }

            Ok(())
        })
    }

    pub(crate) fn pending_retrans(&self, transport: &Transport) -> Result<bool, TransportError> {
        self.with_sessions(transport, |sessions| {
            let sess = self.session(sessions);

            Ok(self.exch(sess).mrp.is_retrans_pending())
        })
    }

    pub(crate) fn pending_ack(&self, transport: &Transport) -> Result<bool, TransportError> {
        self.with_sessions(transport, |sessions| {
            let sess = self.session(sessions);
            let exch = self.exch(sess);

            Ok(exch.mrp.is_ack_pending())
        })
    }
}

impl From<ExchangeId> for TransactionId {
    fn from(id: ExchangeId) -> Self {
        Self::from_raw(id.0)
    }
}

impl Display for ExchangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.session_id(), self.exchange_index())
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for ExchangeId {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "{}::{}", self.session_id(), self.exchange_index())
    }
}

/// A display wrapper for `ExchangeId` which also displays
/// the packet session ID, packet peer session ID and packet exchange ID.
pub struct ExchangeIdDisplay<'a> {
    id: &'a ExchangeId,
    session: &'a Session,
}

impl Display for ExchangeIdDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.session.exchanges[self.id.exchange_index()].as_ref();

        if let Some(state) = state {
            write!(
                f,
                "{} [SID:{:x},RSID:{:x},EID:{:x}]",
                self.id,
                self.session.get_local_sess_id(),
                self.session.get_peer_sess_id(),
                state.exch_id
            )
        } else {
            // This should never happen, as that would mean we have invalid exchange index
            // but let's not crash when displaying that
            write!(f, "{}???", self.id)
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for ExchangeIdDisplay<'_> {
    fn format(&self, f: defmt::Formatter<'_>) {
        let state = self.session.exchanges[self.id.exchange_index()].as_ref();

        if let Some(state) = state {
            defmt::write!(
                f,
                "{} [SID:{:x},RSID:{:x},EID:{:x}]",
                self.id,
                self.session.get_local_sess_id(),
                self.session.get_peer_sess_id(),
                state.exch_id
            )
        } else {
            // This should never happen, as that would mean we have invalid exchange index
            // but let's not crash when displaying that
            defmt::write!(f, "{}???", self.id)
        }
    }
}

#[derive(Debug, PartialEq, Eq, Copy, Clone, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum InitiatorState {
    #[default]
    Owned,
    Dropped,
}

#[derive(Debug, PartialEq, Eq, Copy, Clone, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum ResponderState {
    #[default]
    AcceptPending,
    Owned,
    Dropped,
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum Role {
    Initiator(InitiatorState),
    Responder(ResponderState),
}

impl Role {
    pub fn is_dropped_state(&self) -> bool {
        match self {
            Self::Initiator(state) => *state == InitiatorState::Dropped,
            Self::Responder(state) => *state == ResponderState::Dropped,
        }
    }

    pub fn set_dropped_state(&mut self) {
        match self {
            Self::Initiator(state) => *state = InitiatorState::Dropped,
            Self::Responder(state) => *state = ResponderState::Dropped,
        }
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct ExchangeState {
    pub(crate) exch_id: u16,
    pub(crate) role: Role,
    pub(crate) mrp: ReliableMessage,
    /// The Global Group Encrypted Data Message Counter value reserved for
    /// this exchange's (single) group data message - already covered by a
    /// durably stored boundary, see [`Exchange::initiate_group`].
    ///
    /// Per-exchange rather than per-session, so that two concurrent sends to
    /// the same group cannot consume each other's reservation. `None` for
    /// every other exchange kind.
    #[cfg(feature = "groups")]
    pub(crate) group_data_ctr: Option<u32>,
}

impl ExchangeState {
    pub fn is_for_rx(&self, rx_proto: &ProtoHdr) -> bool {
        self.exch_id == rx_proto.exch_id
            && rx_proto.is_initiator() == matches!(self.role, Role::Responder(_))
    }

    pub(crate) fn post_recv(
        &mut self,
        rx_plain: &PlainHdr,
        rx_proto: &ProtoHdr,
    ) -> Result<(), RxError> {
        self.mrp.post_recv(rx_plain, rx_proto)
    }

    /// Prepare the (re)transmission of a message on this exchange; `msg_ctr` is as with
    /// [`ReliableMessage::pre_send`](crate::mrp::ReliableMessage::pre_send).
    pub fn pre_send(
        &mut self,
        tx_plain: &PlainHdr,
        tx_proto: &mut ProtoHdr,
        msg_ctr: Option<u32>,
        retry_interval_ms: u32,
    ) -> Result<(), TransportError> {
        if matches!(self.role, Role::Initiator(_)) {
            tx_proto.set_initiator();
        } else {
            tx_proto.unset_initiator();
        }

        tx_proto.exch_id = self.exch_id;

        self.mrp
            .pre_send(tx_plain, tx_proto, msg_ctr, retry_interval_ms)
    }

    pub fn retrans_delay_ms(&mut self, jitter_rand: u8, own_active_poll_ms: u32) -> Option<u64> {
        self.mrp
            .retrans
            .as_ref()
            .map(|retrans| retrans.delay_ms(jitter_rand, own_active_poll_ms))
    }
}

/// Meta-data when sending/receving messages via an Exchange.
/// Basically, the protocol ID, the protocol opcode and whether the message should be set in a reliable manner.
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub struct MessageMeta {
    pub proto_id: u16,
    pub proto_opcode: u8,
    pub reliable: bool,
}

impl MessageMeta {
    // Create a new message meta-data instance
    pub const fn new(proto_id: u16, proto_opcode: u8, reliable: bool) -> Self {
        Self {
            proto_id,
            proto_opcode,
            reliable,
        }
    }

    /// Try to cast the protocol opcode to a specific type
    pub fn opcode<T: num::FromPrimitive>(&self) -> Result<T, TransportError> {
        num::FromPrimitive::from_u8(self.proto_opcode)
            .ok_or(TransportErrorCode::InvalidMessage.into())
    }

    /// Check if the protocol opcode is equal to a specific value
    pub fn check_opcode<T: num::FromPrimitive + PartialEq>(
        &self,
        opcode: T,
    ) -> Result<(), TransportError> {
        if self.opcode::<T>()? == opcode {
            Ok(())
        } else {
            Err(TransportErrorCode::InvalidMessage.into())
        }
    }

    /// Create an instance from a ProtoHdr instance
    pub fn from(proto: &ProtoHdr) -> Self {
        Self {
            proto_id: proto.proto_id,
            proto_opcode: proto.proto_opcode,
            reliable: proto.is_reliable(),
        }
    }

    /// Set the protocol ID and opcode into a ProtoHdr instance
    pub fn set_into(&self, proto: &mut ProtoHdr) {
        proto.proto_id = self.proto_id;
        proto.proto_opcode = self.proto_opcode;
        proto.set_vendor(None);

        if self.reliable {
            proto.set_reliable();
        } else {
            proto.unset_reliable();
        }
    }

    pub fn reliable(self, reliable: bool) -> Self {
        Self { reliable, ..self }
    }

    /// Utility method to check if the specific proto opcode in the instance is expecting a TLV payload.
    pub(crate) fn is_tlv(&self) -> bool {
        match self.proto_id {
            PROTO_ID_SECURE_CHANNEL => self
                .opcode::<sc::OpCode>()
                .ok()
                .map(|op| op.is_tlv())
                .unwrap_or(false),
            PROTO_ID_INTERACTION_MODEL => self
                .opcode::<im::OpCode>()
                .ok()
                .map(|op| op.is_tlv())
                .unwrap_or(false),
            _ => false,
        }
    }

    /// Utility method to check if the protocol is Secure Channel, and the opcode is a standalone ACK (`MrpStandaloneAck`).
    pub(crate) fn is_standalone_ack(&self) -> bool {
        self.proto_id == PROTO_ID_SECURE_CHANNEL
            && self.proto_opcode == sc::OpCode::MRPStandAloneAck as u8
    }

    /// Utility method to check if the protocol is Secure Channel, and the opcode is Status.
    pub fn is_sc_status(&self) -> bool {
        self.proto_id == PROTO_ID_SECURE_CHANNEL
            && self.proto_opcode == sc::OpCode::StatusReport as u8
    }

    /// Utility method to check if the protocol is Secure Channel, and the opcode is a new session request.
    pub(crate) fn is_new_session(&self) -> bool {
        self.proto_id == PROTO_ID_SECURE_CHANNEL
            && (self.proto_opcode == sc::OpCode::PBKDFParamRequest as u8
                || self.proto_opcode == sc::OpCode::CASESigma1 as u8)
    }

    /// Utility method to check if the meta-data indicates a message that opens
    /// an unsecured session of its own: a new session request, or a Check-In,
    /// which a device sends on one.
    pub(crate) fn opens_unsecured_session(&self) -> bool {
        self.is_new_session()
            || (self.proto_id == PROTO_ID_SECURE_CHANNEL
                && self.proto_opcode == sc::OpCode::CheckIn as u8)
    }

    /// Utility method to check if the meta-data indicates a new exchange
    pub(crate) fn is_new_exchange(&self) -> bool {
        // Don't create new exchanges for standalone ACKs and for SC status codes
        !self.is_standalone_ack() && !self.is_sc_status()
    }

    /// Whether this message is a *control* message. Control messages
    /// travel on a separate counter space (the "control message
    /// counter") and set the `C` bit in the plain-header Security
    /// Flags. Today only the MCSP opcodes qualify; the transport
    /// layer flips the `C` bit on the outgoing packet based on this.
    pub fn is_control_msg(&self) -> bool {
        self.proto_id == PROTO_ID_SECURE_CHANNEL
            && (self.proto_opcode == sc::OpCode::MsgCounterSyncReq as u8
                || self.proto_opcode == sc::OpCode::MsgCounterSyncResp as u8)
    }
}

impl From<im::OpCode> for MessageMeta {
    /// All IM messages are reliable.
    fn from(opcode: im::OpCode) -> Self {
        Self::new(PROTO_ID_INTERACTION_MODEL, opcode as u8, true)
    }
}

impl Display for MessageMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.proto_id {
            PROTO_ID_SECURE_CHANNEL => {
                if let Ok(opcode) = self.opcode::<sc::OpCode>() {
                    write!(f, "SC::{:?}", opcode)
                } else {
                    write!(f, "SC::{:02x}", self.proto_opcode)
                }
            }
            PROTO_ID_INTERACTION_MODEL => {
                if let Ok(opcode) = self.opcode::<im::OpCode>() {
                    write!(f, "IM::{:?}", opcode)
                } else {
                    write!(f, "IM::{:02x}", self.proto_opcode)
                }
            }
            PROTO_ID_BDX => {
                if let Ok(opcode) = self.opcode::<bdx::OpCode>() {
                    write!(f, "BDX::{:?}", opcode)
                } else {
                    write!(f, "BDX::{:02x}", self.proto_opcode)
                }
            }
            _ => write!(f, "{:02x}::{:02x}", self.proto_id, self.proto_opcode),
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for MessageMeta {
    fn format(&self, f: defmt::Formatter<'_>) {
        match self.proto_id {
            PROTO_ID_SECURE_CHANNEL => {
                if let Ok(opcode) = self.opcode::<sc::OpCode>() {
                    defmt::write!(f, "SC::{:?}", opcode)
                } else {
                    defmt::write!(f, "SC::{:02x}", self.proto_opcode)
                }
            }
            PROTO_ID_INTERACTION_MODEL => {
                if let Ok(opcode) = self.opcode::<im::OpCode>() {
                    defmt::write!(f, "IM::{:?}", opcode)
                } else {
                    defmt::write!(f, "IM::{:02x}", self.proto_opcode)
                }
            }
            PROTO_ID_BDX => {
                if let Ok(opcode) = self.opcode::<bdx::OpCode>() {
                    defmt::write!(f, "BDX::{:?}", opcode)
                } else {
                    defmt::write!(f, "BDX::{:02x}", self.proto_opcode)
                }
            }
            _ => defmt::write!(f, "{:02x}::{:02x}", self.proto_id, self.proto_opcode),
        }
    }
}

/// An RX message pending on an `Exchange` instance.
pub struct RxMessage<'a>(PacketAccess<'a, MAX_RX_BUF_SIZE>);

impl RxMessage<'_> {
    /// Get the meta-data of the pending message
    pub fn meta(&self) -> MessageMeta {
        MessageMeta::from(&self.0.header.proto)
    }

    /// Get the payload of the pending message
    pub fn payload(&self) -> &[u8] {
        &self.0.buf[self.0.payload_start..]
    }
}

/// Accessor to the TX message buffer of the underlying Matter transport stack.
///
/// This is used to construct a new TX message to be sent on an `Exchange` instance.
///
/// NOTE: It is strongly advised to use the `TxMessage` accessor in combination with the `Sender` utility,
/// which takes care of all message retransmission logic. Alternatively, one can use the
/// `Exchange::send` or `Exchange::send_with` which also take care of re-transmissions.
pub struct TxMessage<'a> {
    exchange_id: ExchangeId,
    transport: &'a Transport,
    packet: PacketAccess<'a, MAX_TX_BUF_SIZE>,
    max_payload_len: usize,
}

impl TxMessage<'_> {
    /// Get a reference to the payload buffer of the TX message being built
    pub fn payload(&mut self) -> &mut [u8] {
        &mut self.packet.buf[PacketHdr::HDR_RESERVE..PacketHdr::HDR_RESERVE + self.max_payload_len]
    }

    /// Complete and send a TX message by providing:
    /// - The payload size that was filled-in by user code in the payload buffer returned by `TxMessage::payload`
    /// - The TX message meta-data
    pub fn complete<M>(
        mut self,
        payload_start: usize,
        payload_end: usize,
        meta: M,
    ) -> Result<(), TransportError>
    where
        M: Into<MessageMeta>,
    {
        if payload_start > payload_end || payload_end > self.max_payload_len {
            Err(TransportErrorCode::BufferTooSmall)?;
        }

        let meta: MessageMeta = meta.into();

        self.packet.header.reset();

        meta.set_into(&mut self.packet.header.proto);

        self.transport.with_sessions(|sessions| {
            let session = sessions
                .get(self.exchange_id.session_id())
                .ok_or(TransportErrorCode::NoSession)?;

            let exchange_index = self.exchange_id.exchange_index();

            // Numbered only when the TX loop sends it (see `Session::assign_msg_ctr`)
            let (peer, retransmission, numbered) =
                session.pre_send_queued(Some(exchange_index), &mut self.packet.header)?;

            self.packet.peer = peer;
            self.packet.payload_start = PacketHdr::HDR_RESERVE + payload_start;
            self.packet
                .buf
                .truncate(PacketHdr::HDR_RESERVE + payload_end);
            self.packet.tx_info.payload_state = TxPayloadState::NotEncoded {
                session_id: session.id,
                exchange_index: Some(exchange_index),
                numbered,
            };
            self.packet.tx_info.retransmission = retransmission;
            self.packet.clear_on_drop(false);

            Ok(())
        })
    }
}

/// Outcome from calling `Exchange::wait_tx`
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum TxOutcome {
    /// The other side has acknowledged the last message or the last message was not using the MRP protocol
    /// Stop re-sending.
    Done,
    /// Need to re-send the last message.
    Retransmit,
}

impl TxOutcome {
    /// Check if the outcome is `Done`
    pub const fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }
}

pub struct SenderTx<'a, 'b> {
    sender: &'b mut Sender<'a>,
    message: TxMessage<'a>,
}

impl SenderTx<'_, '_> {
    pub fn split(&mut self) -> (&Exchange<'_>, &mut [u8]) {
        (self.sender.exchange, self.message.payload())
    }

    pub fn payload(&mut self) -> &mut [u8] {
        self.message.payload()
    }

    pub fn complete(
        self,
        payload_start: usize,
        payload_end: usize,
        meta: MessageMeta,
    ) -> Result<(), TransportError> {
        self.message.complete(payload_start, payload_end, meta)?;

        self.sender.initial = false;

        Ok(())
    }
}

/// Utility struct for sending a message with potential retransmissions.
pub struct Sender<'a> {
    exchange: &'a Exchange<'a>,
    initial: bool,
    complete: bool,
}

impl<'a> Sender<'a> {
    fn new(exchange: &'a Exchange<'a>) -> Result<Self, TransportError> {
        exchange.id.check_no_pending_retrans(exchange.transport)?;

        Ok(Self {
            exchange,
            initial: true,
            complete: false,
        })
    }

    /// Get the TX buffer of the underlying Matter stack for (re)constructing a new TX message,
    /// waiting for the TX buffer to become available, if it is not.
    ///
    /// If the method returns `None`, it means that the message was already acknowledged by the other side,
    /// or that the message does not need acknowledgement and re-transmissions.
    ///
    /// When called for the first time, the method will always return a `Some` value, as the message has not been sent even once yet.
    /// Once the method returns `None`, it will always return `None` on subsequent calls, as the message has been acknowledged by the other side.
    ///
    /// Example:
    /// ```ignore
    /// let exchange = ...;
    ///
    /// let sender = exchange.sender()?;
    ///
    /// while let Some(mut tx) = sender.tx().await? {
    ///     let (exchange, payload) = tx.split()?;
    ///
    ///     // Write the message payload in the `payload` `&mut [u8]` slice
    ///     // On every iteration of the loop, write the _same_ payload (as message re-transmission is idempotent w.r.t. the message)
    ///     ...
    ///
    ///     // Complete the payload by providing `MessageMeta`, payload start and payload end
    ///     // On every iteration of the loop, proide the _same_ meta-data (as message re-transmission is idempotent w.r.t. the message)
    ///     let meta = ...;
    ///     let payload_start = ...;
    ///     let payload_end = ...;
    ///
    ///     tx.complete(payload_start, payload_end, meta)?;
    /// }
    /// ```
    pub async fn tx(&mut self) -> Result<Option<SenderTx<'a, '_>>, TransportError> {
        trace!(
            "Sender::tx called, initial={}, complete={}",
            self.initial,
            self.complete
        );
        if self.complete {
            trace!("Sender::tx - already complete, returning None");
            return Ok(None);
        }

        if !self.initial {
            trace!("Sender::tx - not initial, calling wait_tx");
            let outcome = self.exchange.id.wait_tx(self.exchange.transport).await?;
            trace!("Sender::tx - wait_tx returned {:?}", outcome);
            if outcome.is_done() {
                // No need to re-transmit
                self.complete = true;
                trace!("Sender::tx - ACK received, returning None");
                return Ok(None);
            }
            trace!("Sender::tx - need to retransmit");
        }

        let id = self.exchange.id;
        let transport = self.exchange.transport;

        trace!("Sender::tx - calling init_send");
        let tx = id.init_send(transport).await?;
        trace!("Sender::tx - init_send returned");

        if self.initial || id.pending_retrans(transport)? {
            trace!("Sender::tx - returning Some(SenderTx)");
            Ok(Some(SenderTx {
                sender: self,
                message: tx,
            }))
        } else {
            self.complete = true;
            trace!("Sender::tx - no pending retrans, returning None");
            Ok(None)
        }
    }
}

/// Owned-`Self` counterpart to [`SenderTx`].
///
/// Holds the [`Exchange`] by value (rather than via a `&mut` through
/// the parent [`Sender`]), so consumers that consume their exchange
/// can drive the retransmit loop without a self-referential struct.
/// Returned by [`OwnedSender::tx`] when the framework needs the
/// message bytes (re-)built into a fresh TX slot.
///
/// Pair with [`SenderTx`] for the borrowed-self mirror.
pub struct OwnedSenderTx<'a> {
    exchange: Exchange<'a>,
    message: TxMessage<'a>,
}

impl<'a> OwnedSenderTx<'a> {
    /// Get a `(borrowed-exchange, payload-slice)` pair for inspecting
    /// the exchange and writing the message bytes.
    pub fn split(&mut self) -> (&Exchange<'_>, &mut [u8]) {
        (&self.exchange, self.message.payload())
    }

    /// Get a mutable reference to the payload slice the bytes go into.
    pub fn payload(&mut self) -> &mut [u8] {
        self.message.payload()
    }

    /// Commit the bytes currently in the slot. The framework dispatches
    /// the wire-level send asynchronously; this call returns the
    /// [`OwnedSender`] so the caller can ask for the next event
    /// (retransmit, ACK).
    pub fn complete(
        self,
        payload_start: usize,
        payload_end: usize,
        meta: MessageMeta,
    ) -> Result<OwnedSender<'a>, TransportError> {
        self.message.complete(payload_start, payload_end, meta)?;

        Ok(OwnedSender {
            exchange: self.exchange,
            initial: false,
            complete: false,
        })
    }
}

/// Owned-`Self` counterpart to [`Sender`].
///
/// Consumes the [`Exchange`] on construction (via
/// [`Exchange::into_sender`]) and returns it back to the caller when
/// the retransmit loop is done (i.e. when [`OwnedSender::tx`]
/// completes with `Either::Right`, meaning the message has been
/// ACK-ed by the peer or did not require ACK).
///
/// Use cases:
/// - The Interaction Model client (`im::ImClient`) consumes
///   an exchange to drive a single IM transaction end-to-end, and
///   wants to walk the retransmit loop while still owning the
///   `Exchange` for the subsequent receive phase. The owned-`Self`
///   shape avoids a self-referential struct that would otherwise hold
///   both an owned `Exchange` and a `&mut`-Sender on it.
///
/// User loop pattern (mirrors [`Sender`]):
///
/// ```ignore
/// let mut sender = exchange.into_sender()?;
/// let exchange = loop {
///     match sender.tx().await? {
///         Either::Left(mut slot) => {
///             let (_, payload) = slot.split();
///             // Write the message bytes (same every iteration —
///             // retransmission is idempotent w.r.t. the message).
///             let (start, end, meta) = /* … */;
///             sender = slot.complete(start, end, meta)?;
///         }
///         Either::Right(exchange) => break exchange,
///     }
/// };
/// // `exchange` is yours again.
/// ```
pub struct OwnedSender<'a> {
    exchange: Exchange<'a>,
    initial: bool,
    complete: bool,
}

impl<'a> OwnedSender<'a> {
    fn new(exchange: Exchange<'a>) -> Result<Self, TransportError> {
        exchange.id.check_no_pending_retrans(exchange.transport)?;

        Ok(Self {
            exchange,
            initial: true,
            complete: false,
        })
    }

    /// Next event from the framework. Owned-`Self` mirror of
    /// [`Sender::tx`]:
    /// - `Either::Left(slot)` — a TX slot is ready; (re-)build the
    ///   message bytes into it and call `slot.complete(...)` to get
    ///   the `OwnedSender` back for the next iteration.
    /// - `Either::Right(exchange)` — the message has been ACK-ed (or
    ///   did not need an ACK); the loop is done and the exchange is
    ///   returned to the caller.
    pub async fn tx(mut self) -> Result<EitherIo<OwnedSenderTx<'a>, Exchange<'a>>, TransportError> {
        trace!(
            "OwnedSender::tx called, initial={}, complete={}",
            self.initial,
            self.complete
        );
        if self.complete {
            trace!("OwnedSender::tx - already complete, returning exchange");
            return Ok(EitherIo::Right(self.exchange));
        }

        if !self.initial {
            trace!("OwnedSender::tx - not initial, calling wait_tx");
            let outcome = self.exchange.id.wait_tx(self.exchange.transport).await?;
            trace!("OwnedSender::tx - wait_tx returned {:?}", outcome);
            if outcome.is_done() {
                // No need to re-transmit
                self.complete = true;
                trace!("OwnedSender::tx - ACK received, returning exchange");
                return Ok(EitherIo::Right(self.exchange));
            }
            trace!("OwnedSender::tx - need to retransmit");
        }

        let id = self.exchange.id;
        let transport = self.exchange.transport;

        trace!("OwnedSender::tx - calling init_send");
        let tx = id.init_send(transport).await?;
        trace!("OwnedSender::tx - init_send returned");

        if self.initial || id.pending_retrans(transport)? {
            trace!("OwnedSender::tx - returning Left(OwnedSenderTx)");
            Ok(EitherIo::Left(OwnedSenderTx {
                exchange: self.exchange,
                message: tx,
            }))
        } else {
            trace!("OwnedSender::tx - no pending retrans, returning exchange");
            Ok(EitherIo::Right(self.exchange))
        }
    }
}

/// An exchange within a Matter stack, representing a session and an exchange within that session.
///
/// This is the main API for sending and receiving messages within the Matter stack.
/// Used by upper-level layers like the Secure Channel and Interaction Model.
pub struct Exchange<'a> {
    id: ExchangeId,
    transport: &'a Transport,
    rx: Option<RxMessage<'a>>,
}

impl<'a> Exchange<'a> {
    pub(crate) const fn new(id: ExchangeId, transport: &'a Transport) -> Self {
        Self {
            id,
            transport,
            rx: None,
        }
    }

    /// Get the Id of the exchange
    pub fn id(&self) -> ExchangeId {
        self.id
    }

    /// Get the ID of the transaction this exchange carries.
    pub fn transaction_id(&self) -> TransactionId {
        self.id.into()
    }

    /// Get the transport of this exchange
    pub fn transport(&self) -> &'a Transport {
        self.transport
    }

    /// Create a new initiator exchange on the provided Matter stack for the provided session ID.
    #[inline(always)]
    pub fn initiate_for_session<C: Crypto>(
        transport: &'a Transport,
        crypto: C,
        session_id: u32,
    ) -> Result<Self, TransportError> {
        transport.initiate_for_session(crypto, session_id)
    }

    /// Create a new initiator exchange for sending group DATA messages to
    /// `(fab_idx, group_id)` — encrypted with the group's active operational
    /// key and addressed at the group's multicast address.
    ///
    /// Group messages are fire-and-forget: no MRP, no acknowledgements and
    /// no responses — so the exchange is only good for *sending* (e.g. an
    /// Interaction Model invoke with `SuppressResponse`); do not wait for
    /// replies on it. The group's security material (a `GroupKeyMap` entry
    /// plus its key set) must be provisioned on the fabric, else this fails
    /// with [`TransportErrorCode::NotFound`].
    #[cfg(feature = "groups")]
    pub fn initiate_group<C: Crypto, K: crate::persist::KvBlobStoreAccess>(
        node: &'a dyn TransportHost,
        crypto: C,
        kv: K,
        fab_idx: NonZeroU8,
        group_id: u16,
    ) -> Result<Self, TransportError> {
        let transport = node.transport();

        let mut reserved = None;

        node.with_fabrics(&mut |sessions, fabrics| {
            reserved = Some((|| {
                let session_id = sessions
                    .get_or_create_for_group_tx(&crypto, fabrics, fab_idx, group_id)?
                    .id;

                // One group data message per exchange, so exactly one counter
                // value is reserved here.
                let (ctr, boundary) = sessions
                    .reserve_global_group_data_ctr(&crypto)
                    .map_err(|e| e.convert(TransportErrorCode::Crypto))?;

                Ok::<_, TransportError>((session_id, ctr, boundary))
            })());
        });

        let (session_id, group_data_ctr, boundary) = unwrap!(reserved)?;

        // Store the moved boundary BEFORE the reserved value can reach the
        // wire: a restart then resumes past it, so receivers never see a
        // counter value replayed. Writes happen once per
        // `GROUP_DATA_CTR_EPOCH` messages, not per message.
        //
        // So nothing is sent if the boundary cannot be stored.
        if let Some(boundary) = boundary {
            kv.access(|store, buf| {
                store.store(
                    crate::persist::GROUP_DATA_COUNTER_KEY,
                    &boundary.to_le_bytes(),
                    buf,
                )
            })
            .map_err(|e| e.convert(TransportErrorCode::Persist))?;

            debug!(
                "Group data message counter boundary persisted: {}",
                boundary
            );
        }

        let exchange = Self::initiate_for_session(transport, crypto, session_id)?;

        // Stash the reservation in the per-exchange state, which is where
        // `Session::pre_send` picks it up when stamping the message.
        transport.with_sessions(|sessions| {
            let session = sessions
                .get(exchange.id().session_id())
                .ok_or(TransportErrorCode::NoSession)?;

            let exch = session.exchanges[exchange.id().exchange_index()]
                .as_mut()
                .ok_or(TransportErrorCode::NoSession)?;

            exch.group_data_ctr = Some(group_data_ctr);

            Ok::<_, TransportError>(())
        })?;

        Ok(exchange)
    }

    /// Create a new initiator exchange on a new plaintext session to
    /// the given peer address.
    ///
    /// Low-level primitive below the three high-level entry points
    /// (`Exchange::initiate`, `Exchange::establish_pase`,
    /// [`Exchange::initiate_for_session`]): the returned exchange carries the
    /// first handshake message of PASE (`PaseInitiator`) or
    /// CASE (`CaseInitiator`). Use this only when driving a handshake protocol
    /// directly; otherwise prefer `establish_pase` (which runs PASE for you) or
    /// `initiate` (CASE). If there is no space for a new session, an existing
    /// session is evicted and the operation retried.
    #[inline(always)]
    pub async fn initiate_plaintext<C: Crypto>(
        transport: &'a Transport,
        crypto: C,
        peer_addr: network::Address,
    ) -> Result<Self, TransportError> {
        transport.initiate_plaintext(&crypto, peer_addr).await
    }

    /// Resolve an already-commissioned node's operational addresses over mDNS,
    /// returning **every** ranked candidate (best-scored first).
    pub async fn resolve_operational_addrs(
        node: &'a dyn TransportHost,
        fabric_idx: NonZeroU8,
        peer_node_id: NodeId,
    ) -> Result<Vec<network::Address, MAX_RESOLVE_CANDIDATES>, TransportError> {
        let mut compressed_fabric_id = None;

        node.with_fabrics(&mut |_, fabrics| {
            compressed_fabric_id = Some(
                fabrics
                    .fabric(fabric_idx)
                    .map(|fabric| fabric.compressed_fabric_id())
                    .map_err(|e| e.convert(TransportErrorCode::NotFound)),
            );
        });

        node.transport()
            .resolve_operational_addrs(unwrap!(compressed_fabric_id)?, peer_node_id)
            .await
    }

    /// Accepts a new responder exchange pending on the provided Matter stack.
    ///
    /// If there is no new pending responder exchange, the method will wait indefinitely until one appears.
    #[inline(always)]
    pub async fn accept(transport: &'a Transport) -> Result<Self, TransportError> {
        Self::accept_after(transport, 0).await
    }

    /// Accepts a new responder exchange pending on the provided Matter stack, but only if the
    /// pending exchange was pending for longer than `received_timeout_ms`.
    ///
    /// If there is no new pending responder exchange, the method will wait indefinitely until one appears.
    pub async fn accept_after(
        transport: &'a Transport,
        received_timeout_ms: u32,
    ) -> Result<Self, TransportError> {
        if received_timeout_ms > 0 {
            loop {
                // The timer below only matters for a packet that is already waiting to be
                // accepted, so wait for one first: an idle stack does not wake up every
                // `received_timeout_ms` that way
                transport
                    .rx
                    .wait_until(|packet| !packet.buf.is_empty())
                    .await;

                let mut accept = pin!(transport.accept_if(|_, exch, _| {
                    exch.mrp.has_rx_timed_out(received_timeout_ms as _)
                }));

                let mut timer = pin!(Timer::after(Duration::from_millis(
                    received_timeout_ms as u64
                )));

                if let Either::First(exchange) = select(&mut accept, &mut timer).await {
                    break exchange;
                }
            }
        } else {
            // While no handler waits here, a new exchange which its peer can retransmit
            // is dropped at once
            let _acceptor = Acceptor::new(transport);

            transport.accept_if(|_, _, _| true).await
        }
    }

    /// Get access to the pending RX message on this exchange, and consume it when the returned `RxMessage` instance is dropped.
    ///
    /// If there is no pending RX message, the method will wait indefinitely until one appears.
    ///
    /// Note that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    #[inline(always)]
    pub async fn recv(&mut self) -> Result<RxMessage<'_>, TransportError> {
        self.recv_fetch().await?;

        self.rx
            .take()
            .ok_or(TransportErrorCode::InvalidState.into())
    }

    /// Get access to the pending RX message on this exchange, and consume it
    /// by copying the payload into the provided `WriteBuf` instance.
    ///
    /// A syntax sugar for calling ```self.recv().await?``` and then copying the payload.
    ///
    /// Returns the exchange message meta-data.
    ///
    /// If there is no pending RX message, the method will wait indefinitely until one appears.
    ///
    /// If there is already a pending RX message, which was already fetched using `Exchange::recv_fetch` and that
    /// message is not cleared yet using `Exchange::rx_done` or via some of the `Exchange::send*` methods,
    /// the method will return that message.
    ///
    /// Note that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    #[inline(always)]
    pub async fn recv_into(
        &mut self,
        wb: &mut WriteBuf<'_>,
    ) -> Result<MessageMeta, TransportError> {
        let rx = self.recv().await?;

        wb.reset();
        wb.append(rx.payload())
            .map_err(|e| e.convert(TransportErrorCode::BufferTooSmall))?;

        Ok(rx.meta())
    }

    /// Return a _reference_ to the pending RX message on this exchange.
    ///
    /// If there is no pending RX message, the method will wait indefinitely until one appears.
    ///
    /// Unlike `recv` which returns the actual message object which - when dropped - allows the transport to
    /// fetch the _next_ RX message for this or other exchanges, `recv_fetch` keeps the received message around,
    /// which is convenient when the message needs to be examined / processed by multiple layers of application code.
    ///
    /// Note however that this does not come for free - keeping the RX message around means that the transport cannot receive
    /// _other_ RX messages which blocks the whole transport layer, as the transport layer uses a single RX message buffer.
    ///
    /// Therefore, calling `recv_fetch` should be done with care and the message should be marked as processed (and thus dropped) -
    /// via `rx_done` as soon as possible, ideally without `await`-ing between `recv_fetch` and `rx_done`
    ///
    /// Note that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    #[inline(always)]
    pub async fn recv_fetch(&mut self) -> Result<&RxMessage<'a>, TransportError> {
        if self.rx.is_none() {
            let rx = self.id.recv(self.transport).await?;

            self.rx = Some(rx);
        }

        self.rx()
    }

    /// Returns the RX message which was already fetched using a previous call to `recv_fetch`.
    /// If there is no fetched RX message, the method will fail with `TransportErrorCode::InvalidState`.
    ///
    /// This method only exists as a slight optimization for the cases where the user is sure, that there is
    /// an RX message already fetched with `recv_fetch`, as - unlike `recv_fetch` - this method does not `await` and hence
    /// variables used after calling `rx` do not have to be stored in the generated future.
    ///
    /// But in general and putting optimizations aside, it is always safe to replace calls to `rx` with calls to `recv_fetch`.
    #[inline(always)]
    pub fn rx(&self) -> Result<&RxMessage<'a>, TransportError> {
        self.rx
            .as_ref()
            .ok_or(TransportErrorCode::InvalidState.into())
    }

    /// Clears the RX message which was already fetched using a previous call to `recv_fetch`.
    /// If there is no fetched RX message, the method will do nothing.
    #[inline(always)]
    pub fn rx_done(&mut self) -> Result<(), TransportError> {
        self.rx = None;

        Ok(())
    }

    /// Gets access to the TX buffer of the Matter stack for constructing a new TX message.
    /// If the TX buffer is not available, the method will wait indefinitely until it becomes available.
    ///
    /// NOTE:
    /// This is a low-level method that leaves the re-transmission logic on the shoulders of the user.
    /// Therefore, prefer using `Exchange::sender`, `Exchange::send` or `Exchange::send_with` instead.
    ///
    /// Note also that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    #[inline(always)]
    pub async fn init_send(&mut self) -> Result<TxMessage<'_>, TransportError> {
        self.rx = None;

        self.id.init_send(self.transport).await
    }

    /// Waits until the other side acknowledges the last message sent on this exchange,
    /// or until time for a re-transmission had come.
    ///
    /// If the last sent message was not using the MRP protocol, the method will return immediately with `TxOutcome::Done`.
    ///
    /// NOTE:
    /// This is a low-level method that leaves the re-transmission logic on the shoulders of the user.
    /// Therefore, prefer using `Exchange::sender`, `Exchange::send` or `Exchange::send_with` instead.
    ///
    /// Note also that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    #[inline(always)]
    pub async fn wait_tx(&mut self) -> Result<TxOutcome, TransportError> {
        self.rx = None;

        self.id.wait_tx(self.transport).await
    }

    /// Returns `true` if there is a pending message re-transmission.
    /// A re-transmission will be pending if the last sent message was using the MRP protocol, and
    /// an acknowledgement for the other side is still pending.
    ///
    /// NOTE:
    /// This is a low-level method that leaves the re-transmission logic on the shoulders of the user.
    /// Therefore, prefer using `Exchange::sender`, `Exchange::send` or `Exchange::send_with` instead.
    ///
    /// Note also that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    pub fn pending_retrans(&self) -> Result<bool, TransportError> {
        self.id.pending_retrans(self.transport)
    }

    /// Returns `true` if there is a pending message acknowledgement.
    /// An acknowledgement be pending if the last received message was using the MRP protocol, and we have to acknowledge it.
    ///
    /// NOTE:
    /// This is a low-level method that leaves the re-transmission logic on the shoulders of the user.
    /// Therefore, prefer using `Exchange::sender`, `Exchange::send` or `Exchange::send_with` instead.
    ///
    /// Note also that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    pub fn pending_ack(&self) -> Result<bool, TransportError> {
        self.id.pending_ack(self.transport)
    }

    /// Acknowledge the last message received on this exchange (by sending a `MrpStandaloneAck`).
    ///
    /// If the last message was already acknowledged
    /// (either by a previous call to this method, by piggy-backing on a reliable message, or by the Matter stack itself),
    /// this method does nothing.
    ///
    /// Note that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    #[inline(always)]
    pub async fn acknowledge(&mut self) -> Result<(), TransportError> {
        if self.pending_ack()? {
            let tx = self.id.init_send(self.transport).await?;

            if self.pending_ack()? {
                // Check whether we still need to send an ACK.
                // Necessary because we `.await` above, and while we are awaiting, the transport
                // might automatically send an ACK for us.
                // (That is, if the global RX transport buffer happens to be already empty and if the other peer re-sends the message.)
                tx.complete::<MessageMeta>(0, 0, sc::OpCode::MRPStandAloneAck.into())?;
            }
        }

        Ok(())
    }

    /// Wait until the TX buffer is free, so the messages sent on this exchange are handed
    /// to the network, and then a little longer, so that a network stack running on the
    /// same executor gets to transmit them.
    ///
    /// Call this after `acknowledge` and before a long computation that blocks the executor
    /// (the PASE and CASE crypto on a small MCU), so that the peer does not retransmit its
    /// message meanwhile.
    pub async fn flush(&mut self) -> Result<(), TransportError> {
        self.id.init_send(self.transport).await?;

        Timer::after(Duration::from_millis(FLUSH_DELAY_MS)).await;

        Ok(())
    }

    /// Utility for sending a message on this exchange that automatically handles all re-transmission logic
    /// in case the constructed message needs to be send reliably.
    ///
    /// Note that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    pub fn sender(&mut self) -> Result<Sender<'_>, TransportError> {
        self.rx = None;

        Sender::new(self)
    }

    /// Owned-`Self` counterpart to [`Exchange::sender`].
    ///
    /// Consumes the exchange and returns an [`OwnedSender`] that
    /// owns it for the lifetime of the retransmit loop. Once the
    /// loop completes ([`OwnedSender::tx`] returns
    /// `Either::Right(exchange)`), the exchange is handed back to
    /// the caller.
    ///
    /// Used by consumers — such as the IM client — that take an
    /// `Exchange` by value and need to drive a send + receive cycle
    /// in sequence without giving up ownership.
    pub fn into_sender(mut self) -> Result<OwnedSender<'a>, TransportError> {
        self.rx = None;

        OwnedSender::new(self)
    }

    /// Utility for sending a message on this exchange that automatically handles all re-transmission logic
    /// in case the constructed message needs to be send reliably.
    ///
    /// The message is constructed by the provided closure, which is given a `WriteBuf` instance to write the message payload into.
    ///
    /// Note that the closure is expected to construct the exact same message when called multiple times.
    ///
    /// The closure can fail with an error of its own, which ends the sending and is returned.
    ///
    /// Note also that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    pub async fn send_with<F, E>(&mut self, mut f: F) -> Result<(), E>
    where
        F: FnMut(&Exchange, &mut WriteBuf) -> Result<Option<MessageMeta>, E>,
        E: From<TransportError>,
    {
        let mut sender = self.sender()?;

        while let Some(mut tx) = sender.tx().await? {
            let (exchange, payload) = tx.split();

            let mut wb = WriteBuf::new(payload);

            if let Some(meta) = f(exchange, &mut wb)? {
                let payload_start = wb.get_start();
                let payload_end = wb.get_tail();
                tx.complete(payload_start, payload_end, meta)?;
            } else {
                // Closure aborted sending
                break;
            }
        }

        Ok(())
    }

    /// Send the provided exchange meta-data and payload as part of this exchange.
    ///
    /// If the provided exchange meta-data indicates a reliable message, the message will be automatically re-transmitted until
    /// the other side acknowledges it.
    ///
    /// Note that if the uderlying session or exchange tracked by the Matter stack is dropped
    /// (say, because of lack of resources or a hard networking error), the method will return an error.
    pub async fn send<M>(&mut self, meta: M, payload: &[u8]) -> Result<(), TransportError>
    where
        M: Into<MessageMeta>,
    {
        let meta = meta.into();

        self.send_with(|_, wb| {
            wb.append(payload)
                .map_err(|e| e.convert(TransportErrorCode::BufferTooSmall))?;

            Ok::<_, TransportError>(Some(meta))
        })
        .await
    }

    /// Whether this exchange runs over a transport capable of carrying **Large
    /// Messages**, i.e. payloads that do not fit the MRP MTU.
    ///
    /// In practice that means TCP.
    pub fn supports_large_payload(&self) -> Result<bool, TransportError> {
        self.id.supports_large_payload(self.transport)
    }

    /// The largest application payload of one message on this exchange.
    ///
    /// UDP, BTP and group messages stay within the UDP size even with a
    /// `large-buffers-*` feature, which only TCP uses. Over TCP, messages also
    /// stay within the `MAX_TCP_MESSAGE_SIZE` the peer advertised.
    pub fn max_tx_payload_size(&self) -> Result<usize, TransportError> {
        self.id.max_tx_payload_size(self.transport)
    }

    pub fn is_groupcast(&self) -> Result<bool, TransportError> {
        self.id.with_sessions(self.transport, |sessions| {
            Ok(matches!(
                self.id().session(sessions).get_session_mode(),
                SessionMode::Group { .. }
            ))
        })
    }
}

impl Drop for Exchange<'_> {
    fn drop(&mut self) {
        let done = self.id.with_sessions(self.transport, |sessions| {
            let sess = self.id().session(sessions);
            let exch_index = self.id.exchange_index();

            let closed = sess.remove_exch(exch_index);
            let idle = closed && sess.exchanges.iter().all(Option::is_none);

            // RX group sessions (unicast peer = the sender's address) are
            // ephemeral, one per received message — remove them with their
            // last exchange. TX group sessions (multicast peer) stay: the
            // just-queued outgoing packet still needs the session for
            // encoding, and subsequent sends to the same group reuse it
            // (`get_or_create_for_group_tx`); LRU eviction reclaims them.
            if idle
                && matches!(sess.get_session_mode(), SessionMode::Group { .. })
                && !sess.is_peer_multicast()
            {
                // Group session with no remaining exchanges — remove it
                sessions.remove(self.id.session_id());
                self.transport.notify_session_removed();
            } else if idle && *sess.get_session_mode() == SessionMode::PlainText {
                // A plaintext session is of no use without exchanges either, but
                // its last packet may still wait in the TX buffer, so the transport
                // removes it once that packet is gone
                return Ok(false);
            }

            Ok(closed)
        });

        // Wake the transport to close a dropped exchange, or to remove a
        // plaintext session left without exchanges
        if !matches!(done, Ok(true)) {
            self.transport.exchange_dropped.notify();
        }
    }
}

impl Display for Exchange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.id)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::crypto::test_only_crypto;
    use crate::error::TransportErrorCode;
    use crate::im::{self, PROTO_ID_INTERACTION_MODEL};
    use crate::sc::{SessionParameters, DEFAULT_MAX_TCP_MESSAGE_SIZE};
    use crate::session::SessionMode;
    use futures_lite::future::block_on;

    /// Let the peer of `exchange` advertise `size` as its `MAX_TCP_MESSAGE_SIZE`.
    fn set_peer_max_tcp_message_size(transport: &Transport, exchange: &Exchange<'_>, size: u32) {
        transport.with_sessions(|sessions| {
            let session = sessions.get(exchange.id.session_id()).unwrap();
            session.set_peer_session_params(&SessionParameters {
                max_tcp_message_size: Some(size),
                ..Default::default()
            });
        });
    }

    #[test]
    fn tx_payload_limit_matches_peer_transport() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let udp_peer = network::Address::Udp(core::net::SocketAddr::from(([192, 0, 2, 1], 5540)));
        let tcp_peer = network::Address::Tcp(core::net::SocketAddr::from(([192, 0, 2, 2], 5540)));

        let udp = block_on(Exchange::initiate_plaintext(&transport, &crypto, udp_peer)).unwrap();
        let tcp = block_on(Exchange::initiate_plaintext(&transport, &crypto, tcp_peer)).unwrap();
        set_peer_max_tcp_message_size(&transport, &tcp, u32::MAX);

        assert_eq!(
            udp.max_tx_payload_size().unwrap(),
            crate::MAX_TX_UDP_PAYLOAD_SIZE
        );
        assert_eq!(
            tcp.max_tx_payload_size().unwrap(),
            crate::MAX_TX_PAYLOAD_SIZE
        );
        assert!(tcp.max_tx_payload_size().unwrap() >= udp.max_tx_payload_size().unwrap());
    }

    #[test]
    fn tx_message_payload_is_bounded_by_peer_transport() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let udp_peer = network::Address::Udp(core::net::SocketAddr::from(([192, 0, 2, 1], 5540)));
        let tcp_peer = network::Address::Tcp(core::net::SocketAddr::from(([192, 0, 2, 2], 5540)));

        let udp = block_on(Exchange::initiate_plaintext(&transport, &crypto, udp_peer)).unwrap();
        let mut udp_tx = block_on(udp.id.init_send(&transport)).unwrap();
        assert_eq!(udp_tx.payload().len(), crate::MAX_TX_UDP_PAYLOAD_SIZE);
        drop(udp_tx);
        drop(udp);

        let tcp = block_on(Exchange::initiate_plaintext(&transport, &crypto, tcp_peer)).unwrap();
        set_peer_max_tcp_message_size(&transport, &tcp, u32::MAX);
        let mut tcp_tx = block_on(tcp.id.init_send(&transport)).unwrap();
        assert_eq!(tcp_tx.payload().len(), crate::MAX_TX_PAYLOAD_SIZE);
    }

    #[test]
    fn tx_payload_limit_follows_peer_max_tcp_message_size() {
        const OVERHEAD: usize = PacketHdr::HDR_RESERVE + PacketHdr::TAIL_RESERVE;

        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let udp_peer = network::Address::Udp(core::net::SocketAddr::from(([192, 0, 2, 1], 5540)));
        let tcp_peer = network::Address::Tcp(core::net::SocketAddr::from(([192, 0, 2, 2], 5540)));

        let udp = block_on(Exchange::initiate_plaintext(&transport, &crypto, udp_peer)).unwrap();
        let tcp = block_on(Exchange::initiate_plaintext(&transport, &crypto, tcp_peer)).unwrap();

        // A peer that advertises no size receives the default one
        assert_eq!(
            tcp.max_tx_payload_size().unwrap(),
            crate::MAX_TX_PAYLOAD_SIZE.min(DEFAULT_MAX_TCP_MESSAGE_SIZE as usize - OVERHEAD)
        );

        let payload = crate::MAX_TX_UDP_PAYLOAD_SIZE + 100;
        set_peer_max_tcp_message_size(&transport, &tcp, (payload + OVERHEAD) as u32);
        assert_eq!(
            tcp.max_tx_payload_size().unwrap(),
            payload.min(crate::MAX_TX_PAYLOAD_SIZE)
        );

        // Never below the UDP size, which every node receives
        set_peer_max_tcp_message_size(&transport, &tcp, 0);
        assert_eq!(
            tcp.max_tx_payload_size().unwrap(),
            crate::MAX_TX_UDP_PAYLOAD_SIZE
        );

        // Only TCP messages use it
        set_peer_max_tcp_message_size(&transport, &udp, u32::MAX);
        assert_eq!(
            udp.max_tx_payload_size().unwrap(),
            crate::MAX_TX_UDP_PAYLOAD_SIZE
        );
    }

    #[test]
    fn tx_message_complete_rejects_oversized_udp_payload() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let udp_peer = network::Address::Udp(core::net::SocketAddr::from(([192, 0, 2, 1], 5540)));

        let udp = block_on(Exchange::initiate_plaintext(&transport, &crypto, udp_peer)).unwrap();
        let udp_tx = block_on(udp.id.init_send(&transport)).unwrap();
        let err = udp_tx
            .complete(
                0,
                crate::MAX_TX_UDP_PAYLOAD_SIZE + 1,
                im::OpCode::ReportData,
            )
            .unwrap_err();
        assert_eq!(err.code(), TransportErrorCode::BufferTooSmall);
    }

    #[test]
    fn im_opcode_meta() {
        let meta: MessageMeta = im::OpCode::ReadRequest.into();
        assert_eq!(meta.proto_id, PROTO_ID_INTERACTION_MODEL);
        assert_eq!(meta.proto_opcode, 2);
        assert!(meta.reliable);
    }

    fn fill_sessions(transport: &Transport, reserved: bool) {
        transport.with_sessions(|sessions| loop {
            if sessions
                .add(0, reserved, network::Address::new(), None)
                .is_err()
            {
                break;
            }
        });
    }

    #[test]
    fn test_initiate_plaintext_creates_initiator_exchange() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let peer = network::Address::new();

        let exchange = block_on(Exchange::initiate_plaintext(&transport, &crypto, peer)).unwrap();

        exchange
            .id
            .with_sessions(exchange.transport, |sessions| {
                let sess = exchange.id().session(sessions);
                let exch = exchange.id().exch(sess);

                assert!(matches!(exch.role, Role::Initiator(_)));
                assert_eq!(sess.id, exchange.id().session_id());
                assert!(!sess.is_encrypted());
                assert_eq!(*sess.get_session_mode(), SessionMode::PlainText);

                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn test_initiate_plaintext_retries_after_eviction() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let peer = network::Address::new();

        fill_sessions(&transport, false);

        let exchange = block_on(Exchange::initiate_plaintext(&transport, &crypto, peer)).unwrap();

        exchange
            .id
            .with_sessions(exchange.transport, |sessions| {
                let sess = exchange.id().session(sessions);
                let exch = exchange.id().exch(sess);

                assert!(matches!(exch.role, Role::Initiator(_)));
                assert_eq!(sess.id, exchange.id().session_id());
                assert!(!sess.is_encrypted());
                assert_eq!(*sess.get_session_mode(), SessionMode::PlainText);

                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn test_initiate_plaintext_fails_when_no_session_can_be_evicted() {
        let transport = Transport::new(None);
        let crypto = test_only_crypto();
        let peer = network::Address::new();

        fill_sessions(&transport, true);

        let result = block_on(Exchange::initiate_plaintext(&transport, &crypto, peer));

        match result {
            Err(err) => assert!(matches!(err.code(), TransportErrorCode::ResourceExhausted)),
            Ok(_) => panic!("expected ResourceExhausted error"),
        }
    }

    /// An exchange whose session goes while it waits to receive fails, and leaves
    /// the packet of another peer in the RX buffer.
    #[test]
    fn test_recv_after_session_removal_leaves_others_packet() {
        use core::future::Future;
        use core::pin::pin;
        use core::task::{Context, Poll, Waker};

        let transport = Transport::new(None);
        let crypto = test_only_crypto();

        let mut exchange = block_on(Exchange::initiate_plaintext(
            &transport,
            &crypto,
            network::Address::new(),
        ))
        .unwrap();
        let session_id = exchange.id().session_id();

        {
            let mut packet = block_on(transport.get_if_rx(|packet| packet.buf.is_empty()));
            packet.peer = network::Address::Udp(([192, 0, 2, 1], 5540).into());
            unwrap!(packet.buf.extend_from_slice(&[1, 2, 3]));
        }

        let mut cx = Context::from_waker(Waker::noop());

        let mut recv = pin!(exchange.recv());
        assert!(recv.as_mut().poll(&mut cx).is_pending());

        transport.with_sessions(|sessions| sessions.remove(session_id));
        transport.notify_session_removed();

        assert!(matches!(recv.as_mut().poll(&mut cx), Poll::Ready(Err(_))));

        let packet = transport.rx.try_lock().ok().unwrap();
        assert_eq!(&packet.buf[..], &[1, 2, 3]);
    }
}
