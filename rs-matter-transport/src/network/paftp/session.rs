/*
 *
 *    Copyright (c) 2027 Project CHIP Authors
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

//! The state machine of a single PAFTP session: the handshake, the windows, and the
//! fragmentation and reassembly of the Matter messages.

use core::cmp::min;
use core::num::Wrapping;

use crate::network::btp::session::packet::{BtpHdr, HandshakeReq, HandshakeResp};
use crate::network::{NetworkError, NetworkErrorCode, PafAddr, MAX_RX_PACKET_SIZE};
use crate::utils::init::{init, Init};
use crate::utils::storage::{RingBuf, Vec, WriteBuf};
use crate::utils::timers::{Duration, Instant};

use super::MAX_PAFTP_SEGMENT_SIZE;

/// How long a received segment is held without any outgoing data before a stand-alone ACK
/// is sent for it. Well below `PAFTP_ACK_TIMEOUT_SECS`, which the peer applies to our ACKs.
pub(crate) const PAFTP_ACK_SEND_TIMEOUT_SECS: u8 = 2;
/// How long to wait for the peer to acknowledge a segment before the session is considered
/// dead.
pub(crate) const PAFTP_ACK_TIMEOUT_SECS: u8 = 15;
/// How long to wait for the Handshake Response, `PAFTP_CONN_RSP_TIMEOUT` in the specification.
pub(crate) const PAFTP_CONN_RSP_TIMEOUT_SECS: u8 = 5;

/// The only existing version of PAFTP.
const PAFTP_VERSION: u8 = 4;
/// The opcode of the handshake packets.
const HANDSHAKE_OPCODE: u8 = 0x6c;

/// The smallest segment size: the largest header, and one byte of payload.
const MIN_SEGMENT_SIZE: u16 = 6;

/// The largest window of a session.
const MAX_WINDOW_SIZE: u8 = 6;
/// The smallest window of a session. With a smaller one, the two sides may end up waiting
/// for each other.
const MIN_WINDOW_SIZE: u8 = 3;

/// The most segments that can wait for an earlier one. The first segment of a window never
/// waits.
const MAX_WAITING_SEGMENTS: usize = MAX_WINDOW_SIZE as usize - 1;

/// Enough room for a message that is nearly complete when we acknowledge its segments, plus
/// the full window that the peer may send after that.
const RX_BUF_SIZE: usize = MAX_RX_PACKET_SIZE * 2;

/// The segments we send, and which of them the peer has acknowledged.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct SendWindow {
    /// How many more segments the peer can take
    level: u8,
    /// The sequence number of the last segment sent
    last_seq: u8,
    /// Since when we wait for the peer. `Instant::MAX` when we do not.
    waiting_since: Instant,
}

impl SendWindow {
    const fn new() -> Self {
        Self {
            level: 0,
            last_seq: 255,
            waiting_since: Instant::MAX,
        }
    }

    /// Process an ACK of the peer.
    fn acked(&mut self, ack_seq: u8, window_size: u8) {
        let unacked = (Wrapping(self.last_seq) - Wrapping(ack_seq)).0;

        if unacked > window_size - self.level {
            // Ignored rather than failing the session, as the C++ SDK does: it can send such ACKs
            warn!(
                "PAFTP: ignoring an ACK for a segment that is not pending; ack={}, last sent={}",
                ack_seq, self.last_seq
            );
            return;
        }

        self.level = window_size - unacked;
        self.waiting_since = if unacked == 0 {
            Instant::MAX
        } else {
            Instant::now()
        };
    }

    /// Account for a segment which is about to be sent.
    fn sent(&mut self) {
        self.level -= 1;
        self.last_seq = self.last_seq.wrapping_add(1);

        if self.waiting_since == Instant::MAX {
            self.waiting_since = Instant::now();
        }
    }
}

/// A segment that arrived before an earlier one.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct WaitingSegment {
    seq: u8,
    /// The complete segment, including its header
    data: Vec<u8, MAX_PAFTP_SEGMENT_SIZE>,
}

/// The segments we receive, and the messages assembled from them.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct RecvWindow {
    /// The messages received so far, each one prefixed with its length.
    /// The last one might be incomplete.
    buf: RingBuf<RX_BUF_SIZE>,
    /// The number of complete messages in `buf`
    messages: u8,
    /// What remains to be received from the last message in `buf`
    remaining_len: u16,
    /// How many more segments the peer may send before we acknowledge some
    level: u8,
    /// The sequence number of the last segment processed
    last_seq: u8,
    /// Whether `last_seq` is not acknowledged yet
    ack_pending: bool,
    /// When `last_seq` was processed
    received_at: Instant,
    /// The segments that arrived before an earlier one, in no particular order
    waiting: Vec<WaitingSegment, MAX_WAITING_SEGMENTS>,
}

impl RecvWindow {
    const fn new() -> Self {
        Self {
            buf: RingBuf::new(),
            messages: 0,
            remaining_len: 0,
            level: 0,
            last_seq: 255,
            ack_pending: false,
            received_at: Instant::MAX,
            waiting: Vec::new(),
        }
    }

    fn init() -> impl Init<Self> {
        init!(Self {
            buf <- RingBuf::init(),
            messages: 0,
            remaining_len: 0,
            level: 0,
            last_seq: 255,
            ack_pending: false,
            received_at: Instant::MAX,
            waiting <- Vec::init(),
        })
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.messages = 0;
        self.remaining_len = 0;
        self.level = 0;
        self.last_seq = 255;
        self.ack_pending = false;
        self.received_at = Instant::MAX;
        self.waiting.clear();
    }

    /// The sequence number to acknowledge, if any.
    ///
    /// None while a complete message waits to be fetched: the peer could otherwise send more
    /// than what fits in the buffer.
    fn pending_ack(&self) -> Option<u8> {
        (self.ack_pending && self.messages == 0).then_some(self.last_seq)
    }

    /// Process the payload of the next segment in the sequence.
    fn accept(&mut self, hdr: &BtpHdr, seq: u8, payload: &[u8]) -> Result<(), NetworkError> {
        if hdr.is_standalone_ack() {
            if !payload.is_empty() {
                warn!("PAFTP RX: a stand-alone ACK with a payload");
                Err(NetworkErrorCode::InvalidData)?;
            }
        } else {
            self.accept_payload(hdr, payload)?;
        }

        self.level -= 1;
        self.last_seq = seq;
        self.ack_pending = true;
        self.received_at = Instant::now();

        Ok(())
    }

    fn accept_payload(&mut self, hdr: &BtpHdr, payload: &[u8]) -> Result<(), NetworkError> {
        if let Some(msg_len) = hdr.get_msg_len() {
            if hdr.is_continue() || self.remaining_len > 0 {
                warn!("PAFTP RX: a new message before the end of the previous one");
                Err(NetworkErrorCode::InvalidData)?;
            }

            if msg_len == 0 || msg_len as usize > MAX_RX_PACKET_SIZE {
                warn!("PAFTP RX: invalid message length {}", msg_len);
                Err(NetworkErrorCode::InvalidData)?;
            }

            if self.buf.free() < core::mem::size_of::<u16>() {
                warn!("PAFTP RX: the buffer is full");
                Err(NetworkErrorCode::InvalidData)?;
            }

            self.buf.push(&msg_len.to_le_bytes());
            self.remaining_len = msg_len;
        } else if !hdr.is_continue() && !hdr.is_final() {
            warn!("PAFTP RX: a segment without any of the BEGINNING, CONTINUE and ENDING flags");
            Err(NetworkErrorCode::InvalidData)?;
        }

        if payload.is_empty() || payload.len() > self.remaining_len as usize {
            warn!(
                "PAFTP RX: a payload of {} bytes when {} remain",
                payload.len(),
                self.remaining_len
            );
            Err(NetworkErrorCode::InvalidData)?;
        }

        let remaining_len = self.remaining_len - payload.len() as u16;

        if hdr.is_final() != (remaining_len == 0) {
            warn!("PAFTP RX: the segments do not add up to the message length");
            Err(NetworkErrorCode::InvalidData)?;
        }

        if self.buf.free() < payload.len() {
            warn!("PAFTP RX: the buffer is full");
            Err(NetworkErrorCode::InvalidData)?;
        }

        self.buf.push(payload);
        self.remaining_len = remaining_len;

        if hdr.is_final() {
            self.messages += 1;
        }

        Ok(())
    }

    /// Move the oldest complete message to `buf` and return its length.
    /// A message which is larger than `buf` is truncated.
    fn fetch_message(&mut self, buf: &mut [u8]) -> Result<Option<usize>, NetworkError> {
        if self.messages == 0 {
            return Ok(None);
        }

        let mut len = [0; 2];
        if self.buf.pop(&mut len) != len.len() {
            Err(NetworkErrorCode::InvalidData)?;
        }

        let len = u16::from_le_bytes(len) as usize;
        let fetched_len = min(len, buf.len());

        if self.buf.pop(&mut buf[..fetched_len]) != fetched_len {
            Err(NetworkErrorCode::InvalidData)?;
        }

        if fetched_len < len {
            warn!("PAFTP: truncating a message of {} bytes", len);

            for _ in fetched_len..len {
                self.buf.pop_byte().ok_or(NetworkErrorCode::InvalidData)?;
            }
        }

        self.messages -= 1;

        Ok(Some(fetched_len))
    }
}

/// The phase a session is in.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum State {
    /// No peer. As the publisher, waiting for a Handshake Request.
    Idle,
    /// As the subscriber, the Handshake Request is to be sent
    RequestDue,
    /// As the subscriber, waiting for the Handshake Response
    RequestSent,
    /// As the publisher, the Handshake Response is to be sent
    ResponseDue,
    /// The handshake is over
    Established,
}

/// A PAFTP session, in either of the two roles.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Session {
    state: State,
    /// Whether we started the session
    subscriber: bool,
    peer: PafAddr,
    /// The size of a full segment, including its header
    segment_size: u16,
    window_size: u8,
    recv_window: RecvWindow,
    send_window: SendWindow,
}

impl Session {
    pub const fn new() -> Self {
        Self {
            state: State::Idle,
            subscriber: false,
            peer: PafAddr::new(),
            segment_size: 0,
            window_size: 0,
            recv_window: RecvWindow::new(),
            send_window: SendWindow::new(),
        }
    }

    pub fn init() -> impl Init<Self> {
        init!(Self {
            state: State::Idle,
            subscriber: false,
            peer: PafAddr::new(),
            segment_size: 0,
            window_size: 0,
            recv_window <- RecvWindow::init(),
            send_window: SendWindow::new(),
        })
    }

    /// Close the session, and wait for a Handshake Request.
    pub fn reset(&mut self) {
        self.state = State::Idle;
        self.subscriber = false;
        self.peer = PafAddr::new();
        self.segment_size = 0;
        self.window_size = 0;
        self.recv_window.reset();
        self.send_window = SendWindow::new();
    }

    /// Start a session with a peer that we discovered.
    pub fn connect(&mut self, peer: PafAddr) {
        self.reset();

        self.peer = peer;
        self.subscriber = true;
        self.state = State::RequestDue;
    }

    /// The peer of the session, if there is one.
    pub fn peer(&self) -> Option<PafAddr> {
        (self.state != State::Idle).then_some(self.peer)
    }

    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    /// Whether we started the session.
    pub fn is_subscriber(&self) -> bool {
        self.subscriber
    }

    #[cfg(test)]
    pub fn send_level(&self) -> u8 {
        self.send_window.level
    }

    /// Whether the peer takes too long to answer the Handshake Request, or to acknowledge
    /// what we sent.
    pub fn is_timed_out(&self, now: Instant, conn_rsp_secs: u8, ack_secs: u8) -> bool {
        let timeout_secs = if self.state == State::RequestSent {
            conn_rsp_secs
        } else {
            ack_secs
        };

        is_elapsed(self.send_window.waiting_since, now, timeout_secs)
    }

    /// Whether an ACK has to be sent now, without waiting for data to send it with.
    pub fn is_ack_due(&self, now: Instant, timeout_secs: u8) -> bool {
        self.is_established()
            && self.recv_window.pending_ack().is_some()
            && (self.recv_window.level <= 1
                || is_elapsed(self.recv_window.received_at, now, timeout_secs))
    }

    pub fn message_available(&self) -> bool {
        self.recv_window.messages > 0
    }

    /// See [`RecvWindow::fetch_message`].
    pub fn fetch_message(&mut self, buf: &mut [u8]) -> Result<Option<usize>, NetworkError> {
        self.recv_window.fetch_message(buf)
    }

    /// Process a packet from `peer`.
    ///
    /// Anybody can send us a packet, so those which are not for this session are skipped.
    /// An error means that the peer of the session broke the protocol.
    ///
    /// Returns `true` if the packet started a new session.
    pub fn process_rx(&mut self, peer: PafAddr, data: &[u8]) -> Result<bool, NetworkError> {
        let mut iter = data.iter();

        let hdr = match BtpHdr::from((&mut iter).copied()) {
            Ok(hdr) => hdr,
            Err(err) if self.peer() == Some(peer) => Err(err)?,
            Err(_) => {
                warn!("PAFTP: skipping a malformed packet from {}", peer);
                return Ok(false);
            }
        };

        let payload = iter.as_slice();

        debug!(
            "\n>>RCV (PAFTP IO) {} [{}]\n      READ {}B",
            peer,
            hdr,
            payload.len()
        );

        if hdr.is_handshake() {
            return match self.state {
                State::RequestSent if self.peer == peer => {
                    self.process_rx_handshake_resp(&hdr, payload)?;
                    Ok(false)
                }
                State::RequestDue | State::RequestSent => {
                    warn!("PAFTP: skipping an unexpected handshake from {}", peer);
                    Ok(false)
                }
                // The IDs in the address differ for each attempt of the peer, so this is
                // a duplicate
                State::ResponseDue | State::Established if self.peer == peer => {
                    warn!("PAFTP: skipping a duplicate handshake from {}", peer);
                    Ok(false)
                }
                // A new session replaces the current one, whose peer may be gone
                _ => Ok(self.process_rx_handshake_req(peer, &hdr, payload)),
            };
        }

        if self.peer() != Some(peer) || !self.is_established() {
            warn!("PAFTP: skipping a segment from {}, without a session", peer);
            return Ok(false);
        }

        if data.len() > self.segment_size as usize || hdr.get_opcode().is_some() {
            warn!("PAFTP RX: a segment that is too long, or has an opcode");
            Err(NetworkErrorCode::InvalidData)?;
        }

        // Always there, as this is not a handshake
        let seq = hdr.get_seq().ok_or(NetworkErrorCode::InvalidData)?;
        let offset = seq.wrapping_sub(self.recv_window.last_seq.wrapping_add(1));

        if offset >= self.recv_window.level {
            // Most likely a duplicate
            warn!("PAFTP: skipping segment {}, outside of the window", seq);
            return Ok(false);
        }

        if offset > 0 {
            self.store_waiting(seq, data);
            return Ok(false);
        }

        self.process_rx_segment(&hdr, seq, payload)?;
        self.process_waiting()?;

        Ok(false)
    }

    /// Keep a segment until those before it arrive.
    fn store_waiting(&mut self, seq: u8, data: &[u8]) {
        let waiting = &mut self.recv_window.waiting;

        if waiting.iter().any(|segment| segment.seq == seq) {
            warn!("PAFTP: skipping segment {}, a duplicate", seq);
            return;
        }

        debug!("PAFTP: segment {} arrived early", seq);

        // The window and the segment size are checked already, so both always fit
        let segment = WaitingSegment {
            seq,
            data: unwrap!(Vec::from_slice(data)),
        };

        if waiting.push(segment).is_err() {
            warn!("PAFTP: no room for segment {}", seq);
        }
    }

    /// Process the segments that waited for the one just processed.
    fn process_waiting(&mut self) -> Result<(), NetworkError> {
        loop {
            let next_seq = self.recv_window.last_seq.wrapping_add(1);

            let Some(index) = self
                .recv_window
                .waiting
                .iter()
                .position(|segment| segment.seq == next_seq)
            else {
                break Ok(());
            };

            let segment = self.recv_window.waiting.swap_remove(index);

            let mut iter = segment.data.iter();
            let hdr = BtpHdr::from((&mut iter).copied())?;

            self.process_rx_segment(&hdr, next_seq, iter.as_slice())?;
        }
    }

    fn process_rx_segment(
        &mut self,
        hdr: &BtpHdr,
        seq: u8,
        payload: &[u8],
    ) -> Result<(), NetworkError> {
        self.recv_window.accept(hdr, seq, payload)?;

        if let Some(ack_seq) = hdr.get_ack() {
            self.send_window.acked(ack_seq, self.window_size);
        }

        Ok(())
    }

    /// Process a Handshake Request. An invalid one leaves the current session as it is.
    ///
    /// Returns `true` if the request started a new session.
    fn process_rx_handshake_req(&mut self, peer: PafAddr, hdr: &BtpHdr, payload: &[u8]) -> bool {
        let req = match HandshakeReq::from(payload.iter().copied()) {
            Ok(req) if is_valid_handshake(hdr) => req,
            _ => {
                warn!(
                    "PAFTP: skipping a malformed Handshake Request from {}",
                    peer
                );
                return false;
            }
        };

        // The supported versions, 4 bits each
        if !(0..8).any(|index| (req.versions >> (index * 4)) & 0x0f == PAFTP_VERSION as u32) {
            warn!("PAFTP: {} does not support version 4", peer);
            return false;
        }

        let segment_size = match req.mtu {
            0 => MAX_PAFTP_SEGMENT_SIZE as u16,
            mtu => min(mtu, MAX_PAFTP_SEGMENT_SIZE as u16),
        };

        if segment_size < MIN_SEGMENT_SIZE {
            warn!("PAFTP: the MTU of {} is too small: {}", peer, segment_size);
            return false;
        }

        let window_size = min(req.window_size, max_window_size(segment_size));

        if window_size < MIN_WINDOW_SIZE {
            warn!(
                "PAFTP: the window of {} is too small: {}",
                peer, window_size
            );
            return false;
        }

        self.reset();

        self.peer = peer;
        self.state = State::ResponseDue;
        self.setup(segment_size, window_size);

        true
    }

    /// Process the Handshake Response to our request.
    fn process_rx_handshake_resp(
        &mut self,
        hdr: &BtpHdr,
        payload: &[u8],
    ) -> Result<(), NetworkError> {
        if !is_valid_handshake(hdr) {
            warn!("PAFTP RX: a malformed Handshake Response");
            Err(NetworkErrorCode::InvalidData)?;
        }

        let resp = HandshakeResp::from(payload.iter().copied())?;

        // The peer selects among what we offered
        if resp.version != PAFTP_VERSION
            || !(MIN_SEGMENT_SIZE..=MAX_PAFTP_SEGMENT_SIZE as u16).contains(&resp.mtu)
            || !(MIN_WINDOW_SIZE..=max_window_size(MAX_PAFTP_SEGMENT_SIZE as u16))
                .contains(&resp.window_size)
        {
            warn!("PAFTP RX: an unacceptable Handshake Response: {:?}", resp);
            Err(NetworkErrorCode::InvalidData)?;
        }

        self.setup(resp.mtu, resp.window_size);
        self.state = State::Established;
        self.send_window.waiting_since = Instant::MAX;

        // The response is segment 0 of the peer, which waits for its ACK. It does not count
        // against our window though, as the C++ SDK does not count it either.
        self.recv_window.last_seq = 0;
        self.recv_window.ack_pending = true;
        self.recv_window.received_at = Instant::now();

        Ok(())
    }

    fn setup(&mut self, segment_size: u16, window_size: u8) {
        debug!(
            "PAFTP: session with {}, segment size: {}, window size: {}",
            self.peer, segment_size, window_size
        );

        self.segment_size = segment_size;
        self.window_size = window_size;
        self.recv_window.level = window_size;
        self.send_window.level = window_size;
    }

    /// Write the handshake packet that is due to `buf`, if any, and return its length.
    pub fn prep_tx_handshake(&mut self, buf: &mut [u8]) -> Result<Option<usize>, NetworkError> {
        let mut hdr = BtpHdr::new();
        hdr.set_handshake();
        hdr.set_opcode(Some(HANDSHAKE_OPCODE));

        let mut wb = WriteBuf::new(buf);

        match self.state {
            State::RequestDue => {
                let req = HandshakeReq {
                    versions: PAFTP_VERSION as u32,
                    mtu: MAX_PAFTP_SEGMENT_SIZE as u16,
                    window_size: max_window_size(MAX_PAFTP_SEGMENT_SIZE as u16),
                };

                debug!(
                    "\n<<SND (PAFTP IO) {} [{}]\n      HANDSHAKE REQ {:?}",
                    self.peer, hdr, req
                );

                hdr.encode(&mut wb)?;
                req.encode(&mut wb)?;

                // The request has no sequence number, but we do wait for its response
                self.send_window.waiting_since = Instant::now();
                self.state = State::RequestSent;
            }
            State::ResponseDue => {
                let resp = HandshakeResp {
                    version: PAFTP_VERSION,
                    mtu: self.segment_size,
                    window_size: self.window_size,
                };

                debug!(
                    "\n<<SND (PAFTP IO) {} [{}]\n      HANDSHAKE RESP {:?}",
                    self.peer, hdr, resp
                );

                hdr.encode(&mut wb)?;
                resp.encode(&mut wb)?;

                // The response is our segment 0
                self.send_window.sent();
                self.state = State::Established;
            }
            _ => return Ok(None),
        }

        Ok(Some(wb.get_tail()))
    }

    /// Write the next segment of `data` to `buf`, and return its length.
    /// `offset` is where that segment starts, and is moved to its end.
    ///
    /// Without `data`, the segment is a stand-alone ACK.
    ///
    /// Returns `None` if nothing can be sent for now.
    pub fn prep_tx_data(
        &mut self,
        data: &[u8],
        offset: &mut usize,
        buf: &mut [u8],
    ) -> Result<Option<usize>, NetworkError> {
        let ack = self.recv_window.pending_ack();

        // The last place in the window of the peer is only for a segment with an ACK:
        // both sides could otherwise fill the window of the other one, and wait forever
        if !self.is_established()
            || self.send_window.level == 0
            || self.send_window.level == 1 && ack.is_none()
            || data.is_empty() && ack.is_none()
        {
            return Ok(None);
        }

        let mut hdr = BtpHdr::new();
        hdr.set_seq(Some(self.send_window.last_seq.wrapping_add(1)));
        hdr.set_ack(ack);

        let mut payload: &[u8] = &[];

        if !data.is_empty() {
            if *offset == 0 {
                hdr.set_msg_len(Some(data.len() as u16));
            } else {
                hdr.set_continue();
            }

            let remaining = &data[*offset..];
            let len = min(remaining.len(), self.segment_size as usize - hdr.len());

            if len == remaining.len() {
                hdr.set_final();
            }

            payload = &remaining[..len];
        }

        debug!(
            "\n<<SND (PAFTP IO) {} [{}]\n      WRITE {}B",
            self.peer,
            hdr,
            payload.len()
        );

        let mut wb = WriteBuf::new(buf);
        hdr.encode(&mut wb)?;
        wb.append(payload)?;

        *offset += payload.len();
        self.send_window.sent();

        if ack.is_some() {
            self.recv_window.ack_pending = false;
            self.recv_window.level = self.window_size;
        }

        Ok(Some(wb.get_tail()))
    }
}

fn is_elapsed(since: Instant, now: Instant, secs: u8) -> bool {
    since
        .checked_add(Duration::from_secs(secs as _))
        .map(|expires| expires <= now)
        .unwrap_or(false)
}

/// Whether the header is the one of a Handshake Request or Response.
fn is_valid_handshake(hdr: &BtpHdr) -> bool {
    hdr.is_handshake()
        && hdr.is_final()
        && !hdr.is_continue()
        && hdr.get_ack().is_none()
        && hdr.get_opcode() == Some(HANDSHAKE_OPCODE)
}

/// The largest window for which a full window of segments fits in half of our buffer.
fn max_window_size(segment_size: u16) -> u8 {
    min(
        (RX_BUF_SIZE / 2) as u16 / segment_size,
        MAX_WINDOW_SIZE as u16,
    ) as u8
}
