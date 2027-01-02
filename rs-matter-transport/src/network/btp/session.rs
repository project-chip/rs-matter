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

use core::cmp::min;
use core::num::Wrapping;

use crate::network::btp::session::packet::{HandshakeReq, HandshakeResp};
use crate::network::btp::{GATT_HEADER_SIZE, MAX_MTU, MIN_MTU};
use crate::network::{BtAddr, MAX_RX_PACKET_SIZE};
use crate::network::{NetworkError, NetworkErrorCode};
use crate::utils::init::{init, Init};
use crate::utils::storage::{RingBuf, WriteBuf};
use crate::utils::timers::{Duration, Instant};

use self::packet::BtpHdr;

pub(crate) mod packet;

/// Matter Core spec constant:
/// The maximum amount of time after receipt of a segment before a stand-alone ACK must be sent.
///
/// This is also the time the *peer* waits for our ACK before it tears the BTP session down,
/// so stand-alone ACKs must go out well before it - see `BTP_ACK_SEND_TIMEOUT_SECS`.
#[allow(dead_code)]
pub(crate) const BTP_ACK_TIMEOUT_SECS: u8 = BTP_CONN_IDLE_TIMEOUT_SECS / 2;
/// How long a received segment is held without any outgoing data before a stand-alone ACK
/// is sent for it.
///
/// Deliberately a small fraction of `BTP_ACK_TIMEOUT_SECS`: the peer starts its own
/// `BTP_ACK_TIMEOUT` clock the moment it sends the segment, so an ACK sent at (or near)
/// that deadline arrives too late and the peer closes the session. This matters whenever
/// a Matter response over BTP takes long - e.g. `ConnectNetwork`, which is only answered
/// once the operational network is joined. The C++ SDK sends its stand-alone ACKs after 2.5s.
pub(crate) const BTP_ACK_SEND_TIMEOUT_SECS: u8 = 2;
/// Matter Core spec constant:
/// The maximum amount of time no unique data has been sent over a BTP session before the
/// Central Device must close the BTP session.
pub(crate) const BTP_CONN_IDLE_TIMEOUT_SECS: u8 = 30;

/// The only existing version of BTP.
const BTP_VERSION: u8 = 4;

/// Represents the sending window of a BTP session, as per the Matter Core spec.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct SendWindow {
    /// The negotiated window size
    window_size: u8,
    /// The current level of the window. 0 means the window is completely full
    level: u8,
    /// The last sequence number sent
    last_sent_seq_num: u8,
    /// The instant when the last BTP segment was sent. `Instant::MAX` means no segment was received yet.
    sent_at: Instant,
}

impl SendWindow {
    /// Initialize a new sending window with the provided window size
    const fn new() -> Self {
        Self {
            window_size: 0,
            level: 0,
            last_sent_seq_num: 255,
            sent_at: Instant::MAX,
        }
    }

    fn reset(&mut self) {
        self.window_size = 0;
        self.level = 0;
        self.last_sent_seq_num = 255;
        self.sent_at = Instant::MAX;
    }

    /// Update the sending window level when a new BTP segment had arrived,
    /// based on the ACK seq num in the incoming packet (if any).
    fn accept_incoming(&mut self, hdr: &BtpHdr) -> Result<(), NetworkError> {
        let Some(ack_seq_num) = hdr.get_ack() else {
            return Ok(());
        };

        if self.last_sent_seq_num == ack_seq_num {
            self.level = self.window_size;
            self.sent_at = Instant::MAX;
        } else {
            // Two examples just to clarify the logic of computing `unacknowledged`:
            //
            // Example 1:
            // We got an ACK for a seq num which is smaller than the last one we have sent
            // - if we have sent i.e. sequence numbers [3, 4, 5, 6, 7]
            // - i.e. our `last_sent_seq_num` would be = 7
            // - ... and we got ACK = 5
            // ... the unacknowledged packets are [6, 7] = 2 of these
            // which is computed as 7 - 5 = 2
            // ... and `(Wrapping(last_sent_seq_num) - Wrapping(ack_seq_num)).0` obviously gives 2
            //
            // Example 2:
            // We got an ACK for a seq num which is bigger than the last one we have sent.
            // This might happen if the sequence number has wrapped around (which might well
            // happen, as it is only one byte).
            //
            // In this case, the the number of packets we have sent and which remain un-acknowledged
            // has to account for the wrapping of the sequence number.
            // I.e.
            // - if we have sent i.e. sequence numbers [254, 255, 0, 1, 2]
            // - i.e. our `last_sent_seq_num` would be = 2
            // - ... and we got ACK = 254
            // ... the unacknowledged packets are [255, 0, 2, 1] = 4 of these
            // which is computed as 255 - 254 + 2 + 1 = 4
            // ... and `(Wrapping(last_sent_seq_num) - Wrapping(ack_seq_num)).0` (non-)obviously gives 4 as well!

            let unacknowledged = (Wrapping(self.last_sent_seq_num) - Wrapping(ack_seq_num)).0;

            if unacknowledged > self.window_size - self.level {
                warn!(
                    "RX data integrity failure: ACK for a packet that was not sent; ack={}, last sent={}",
                    ack_seq_num, self.last_sent_seq_num
                );
                Err(NetworkErrorCode::InvalidData)?;
            }

            // Adjust our "fullness" level with the number of packets that have been acknowledged
            self.level = self.window_size - unacknowledged;
            self.sent_at = Instant::now();
        }

        Ok(())
    }

    /// Return true if the sending window is full.
    ///
    /// A reference to the receiving window is necessary, because - as per the Matter Core spec -
    /// the window is considered also full at level = 1 if the receiving window does not have
    /// a pending ACK.
    fn is_full(&self, recv_window: &RecvWindow) -> bool {
        self.level == 0 || self.level == 1 && recv_window.ack_level == 0
    }

    /// Return the next sequence to be used when sending a BTP segment.
    fn next_seq_num(&self) -> u8 {
        self.last_sent_seq_num.wrapping_add(1)
    }

    /// Update the state of the window after sending a BTP segment.
    /// Basically decreases the window level, updates the next sequence num and
    /// records the current instant as the time when the last BTP segment was sent.
    fn post_send(&mut self) {
        self.level -= 1;
        self.last_sent_seq_num = self.last_sent_seq_num.wrapping_add(1);
        self.sent_at = Instant::now();
    }
}

/// Enough room for one full Matter message + one extra
const MAX_MESSAGE_SIZE: usize = MAX_RX_PACKET_SIZE * 2;

/// Represents the receiving window of a BTP session, as per the Matter Core spec.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct RecvWindow {
    /// A ring-buffer holding all received BTP segment' payloads, including not been fully processed yet
    buf: RingBuf<MAX_MESSAGE_SIZE>,
    /// The number of complete Matter messages (i.e. BTP SDU payloads) currently in the buffer
    buf_messages_ct: u8,
    /// The current level of the window. 0 means the window is completely full
    level: u8,
    /// The level of the window that would be re-gained when sending ACK for the sequence kept in `ack_seq`
    ack_level: u8,
    /// The sequence that should be ACKed. If `ack_level` is 0, this is not used.
    ack_seq: u8,
    /// The instant when the last BTP segment was received. `Instant::MAX` means no packet was received yet.
    received_at: Instant,
    /// The remaining length of the current SDU being received. Used for packet validity checking only.
    rem_msg_len: u16,
}

impl RecvWindow {
    const fn new() -> Self {
        Self {
            buf: RingBuf::new(),
            buf_messages_ct: 0,
            level: 0,
            ack_level: 0,
            ack_seq: 255,
            received_at: Instant::MAX,
            rem_msg_len: 0,
        }
    }

    /// Create an in-place initializer for a receiving window with the provided window size.
    fn init() -> impl Init<Self> {
        init!(Self {
            buf <- RingBuf::init(),
            buf_messages_ct: 0,
            level: 0,
            ack_level: 0,
            ack_seq: 255,
            received_at: Instant::MAX,
            rem_msg_len: 0,
        })
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.buf_messages_ct = 0;
        self.level = 0;
        self.ack_level = 0;
        self.ack_seq = 255;
        self.received_at = Instant::MAX;
        self.rem_msg_len = 0;
    }

    /// Process an incoming BTP segment, updating the state of the window accordingly.
    fn accept_incoming(
        &mut self,
        hdr: &BtpHdr,
        payload: &[u8],
        mtu: u16,
    ) -> Result<(), NetworkError> {
        // Check received packet integrity, as per the Matter Core spec
        self.check_data_integrity(hdr, payload, mtu)?;

        if let Some(msg_len) = hdr.get_msg_len() {
            if msg_len <= mtu && !hdr.is_final() {
                warn!("RX data integrity failure: An SDU that fits in a single BTP segment must be final");
                Err(NetworkErrorCode::InvalidData)?;
            }

            self.rem_msg_len = msg_len;

            if msg_len > 0 {
                if self.buf.free() >= core::mem::size_of::<u16>() {
                    // New SDU; skip 0-length ones as they do not contain Matter messages
                    self.buf.push(&u16::to_le_bytes(msg_len));
                } else {
                    warn!("RX data integrity failure: got more data when the ring-buffer is full. Is the other party overflowing our recv window?");
                    Err(NetworkErrorCode::InvalidData)?;
                }
            }
        }

        if self.rem_msg_len < payload.len() as u16 {
            warn!("RX data integrity failure: Packet contains more data than the message length");
            Err(NetworkErrorCode::InvalidData)?;
        }

        self.rem_msg_len -= payload.len() as u16;
        if hdr.is_final() && self.rem_msg_len > 0 {
            warn!(
                "RX data integrity failure: Packet is final but the message length is not reached"
            );
            Err(NetworkErrorCode::InvalidData)?;
        }

        if self.buf.free() < payload.len() {
            warn!("RX data integrity failure: got more data when the ring-buffer is full. Is the other party overflowing our recv window?");
            Err(NetworkErrorCode::InvalidData)?;
        }

        self.buf.push(payload);
        self.level -= 1;
        // Unwrap is safe because we are only processing BTP data segments here and they always have a sequence number
        self.ack_seq = unwrap!(hdr.get_seq());
        self.ack_level += 1;
        self.received_at = Instant::now();

        if hdr.is_final() && !payload.is_empty() {
            self.buf_messages_ct += 1;
        }

        Ok(())
    }

    fn check_data_integrity(
        &self,
        hdr: &BtpHdr,
        payload: &[u8],
        mtu: u16,
    ) -> Result<(), NetworkError> {
        if hdr.is_handshake() {
            warn!("RX data integrity failure: Handshake packets are not allowed here");
            return Err(NetworkErrorCode::InvalidData.into());
        }

        if hdr.get_opcode().is_some() {
            warn!("RX data integrity failure: Data and standalone ACK packets must not have an opcode");
            return Err(NetworkErrorCode::InvalidData.into());
        }

        if hdr.is_standalone_ack() {
            if !payload.is_empty() {
                warn!("RX data integrity failure: Standalone ACKs don't have a payload");
                return Err(NetworkErrorCode::InvalidData.into());
            }
        } else {
            if hdr.get_msg_len().is_none() && !hdr.is_continue() && !hdr.is_final() {
                warn!("RX data integrity failure: Should have at least one of BEGINNING_SEGMENT/CONTINUE/ENDING_SEGMENT raised");
                return Err(NetworkErrorCode::InvalidData.into());
            }

            if hdr.get_msg_len().is_some() && hdr.is_continue() {
                warn!("RX data integrity failure: Cannot have both BEGINNING_SEGMENT and CONTINUE raised");
                return Err(NetworkErrorCode::InvalidData.into());
            }

            if !hdr.is_final() && payload.len() + hdr.len() != mtu as usize {
                warn!("RX data integrity failure: Non-final packets should have a size equal to the MTU size");
                return Err(NetworkErrorCode::InvalidData.into());
            }
        }

        if self.level == 0 {
            warn!("RX data integrity failure: The peer sent more packets than our receive window allows");
            return Err(NetworkErrorCode::InvalidData.into());
        }

        if hdr
            .get_seq()
            .map(|seq| self.ack_seq.wrapping_add(1) != seq)
            .unwrap_or(true)
        {
            warn!(
                "RX data integrity failure: Data packets must have a sequence number which is equal to the last one received + 1; expected={}, actual={:?}",
                self.ack_seq.wrapping_add(1),
                hdr.get_seq());
            return Err(NetworkErrorCode::InvalidData.into());
        }

        Ok(())
    }

    fn check_handshake_integrity(hdr: &BtpHdr) -> Result<(), NetworkError> {
        if !hdr.is_handshake() // Data packets are not allowed here
            || !hdr.is_final() // Handshake packets must be final
            || !matches!(hdr.get_opcode(), Some(0x6c)) // Handshake packets must have (the only existing) opcode 0x6c
            || hdr.get_msg_len().is_some() // Handshake packets must not have a message length
            || hdr.is_continue() // Handshake packets must not be continue packets
            || hdr.get_seq().is_some() // Handshake packets must not have a sequence number
            || hdr.get_ack().is_some()
        // Handshake packets must not have an ACK
        {
            warn!("RX handshake integrity failure: {}", hdr);
            return Err(NetworkErrorCode::InvalidData.into());
        }

        Ok(())
    }

    /// Return the sequence number that should be ACKed, if any.
    fn pending_ack(&self) -> Option<u8> {
        if self.ack_level > 0 && self.buf_messages_ct == 0 {
            // Do not send ACKs when there is one complete message in the buffer, or else we risk overflowing the buffer
            Some(self.ack_seq)
        } else {
            None
        }
    }

    /// Update the state of the window after sending a BTP segment.
    /// Basically increases the window level, based on the last ACKed sequence num.
    fn post_send(&mut self) {
        if self.pending_ack().is_some() {
            self.level += self.ack_level;
            self.ack_level = 0;
        }
    }

    /// Pops and fetches one SDU payload (a.k.a. a Matter message) from the front of the buffer.
    /// Returns the size of the fetched SDU payload, or the buffer size if the SDU is larger.
    ///
    /// If there are no complete SDUs inside the buffer, the method will return 0.
    fn fetch_message(&mut self, buf: &mut [u8]) -> Result<usize, NetworkError> {
        if self.buf_messages_ct == 0 {
            return Ok(0);
        }

        let len = u16::from_le_bytes([
            self.buf.pop_byte().ok_or(NetworkErrorCode::InvalidData)?,
            self.buf.pop_byte().ok_or(NetworkErrorCode::InvalidData)?,
        ]) as usize;

        let pop_len = min(len, buf.len());

        if self.buf.pop(&mut buf[..pop_len]) != pop_len {
            Err(NetworkErrorCode::InvalidData)?;
        }

        if pop_len < len {
            warn!("Truncating packet");

            for _ in pop_len..len {
                if self.buf.pop_byte().is_none() {
                    Err(NetworkErrorCode::InvalidData)?;
                }
            }
        }

        self.buf_messages_ct -= 1;

        Ok(pop_len)
    }
}

/// Represents a BTP Session, as per the Matter Core spec.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Session {
    initiator: bool,
    address: BtAddr,
    version: u8,
    mtu: u16,
    window_size: u8,
    handshake_pending: bool,
    recv_window: RecvWindow,
    send_window: SendWindow,
    strict_mtu_nego: bool,
}

impl Session {
    pub const fn new() -> Self {
        Self {
            initiator: false,
            address: BtAddr([0; 6]),
            version: 0,
            mtu: 0,
            window_size: 0,
            handshake_pending: false,
            recv_window: RecvWindow::new(),
            send_window: SendWindow::new(),
            strict_mtu_nego: false,
        }
    }

    /// Return an in-place initializer for a new BTP session with the provided address, version,
    /// MTU and window size.
    ///
    /// Initializing a session is done based on the data that had arrived in the Handshake Request message,
    /// written by a remote peer on the `C1` characteristic.
    pub fn init() -> impl Init<Self> {
        init!(Self {
            initiator: false,
            address: BtAddr(Default::default()),
            version: 0,
            mtu: 0,
            window_size: 0,
            handshake_pending: false,
            recv_window <- RecvWindow::init(),
            send_window: SendWindow::new(),
            strict_mtu_nego: false,
        })
    }

    pub fn reset(&mut self) {
        self.address = BtAddr([0; 6]);
        self.version = 0;
        self.mtu = 0;
        self.window_size = 0;
        // Preserve the role across a reset. An initiator (GATT Central) must
        // re-arm its pending handshake so that the next connection starts with
        // us sending the Handshake Request; a responder (Peripheral) waits for
        // the peer's request, so it stays `false`.
        self.handshake_pending = self.initiator;
        self.recv_window.reset();
        self.send_window.reset();
    }

    pub fn set_strict_mtu_nego(&mut self, strict_mtu_nego: bool) {
        self.strict_mtu_nego = strict_mtu_nego;
    }

    pub fn set_initiator(&mut self, initiator: bool) {
        self.initiator = initiator;
        self.handshake_pending = initiator;
    }

    /// Return an in-place initializer for a new BTP session with the provided address, version,
    /// MTU and window size.
    ///
    /// Initializing a session is done based on the data that had arrived in the Handshake Request message,
    /// written by a remote peer on the `C1` characteristic.
    fn setup(&mut self, address: BtAddr, version: u8, mtu: u16, window_size: u8) {
        self.address = address;
        self.version = version;
        self.mtu = mtu;
        self.window_size = window_size;
        self.handshake_pending = !self.initiator;
        self.recv_window.level = window_size;
        self.send_window.window_size = window_size;
        self.send_window.level = window_size;

        if self.initiator {
            // As the initiator (GATT Central), the peer's Handshake *Response* is,
            // per the Matter Core spec, the peer's implicit BTP sequence number 0.
            // So the peer's first *data* segment is seq 1, and we must record that
            // we've "received" seq 0 - otherwise the sequence-integrity check
            // rejects the peer's first data packet (it expects seq 0, gets 1).
            //
            // (The responder side has no matching adjustment: our Handshake
            // *Request* carries no sequence number, so the responder correctly
            // expects our first data segment at seq 0.)
            self.recv_window.ack_seq = 0;
        }
    }

    /// Return the address of the remote peer.
    pub fn address(&self) -> BtAddr {
        self.address
    }

    /// Whether the session has been established (its BTP handshake has completed
    /// and a window has been negotiated).
    ///
    /// Until this is true - notably in the window between an initiator sending
    /// its Handshake Request and receiving the Response - the session has no
    /// negotiated address/window yet, and outgoing SDUs must be held rather than
    /// sent or discarded.
    pub fn is_established(&self) -> bool {
        self.address != BtAddr([0; 6])
    }

    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    pub fn is_handshake_due(&self) -> bool {
        self.handshake_pending
    }

    /// Return true if this session is in a state where an ACK is available and needs to be sent immediately.
    /// I.e. the inactivity timeout had expired, or the window is full.
    pub fn is_ack_due(&self, now: Instant, ack_timeout_secs: u16) -> bool {
        self.recv_window.pending_ack().is_some()
            && (self.recv_window.level <= 1
                || self
                    .recv_window
                    .received_at
                    .checked_add(Duration::from_secs(ack_timeout_secs as _))
                    .map(|expires| expires <= now)
                    .unwrap_or(false))
    }

    /// Return true if this session needs to be removed due to inactivity.
    /// (I.e. the remote peer did not sent an ACK in due time.)
    pub fn is_timed_out(&self, now: Instant, conn_idle_timeout_secs: u16) -> bool {
        self.send_window
            .sent_at
            .checked_add(Duration::from_secs(conn_idle_timeout_secs as _))
            .map(|expires| expires < now)
            .unwrap_or(false)
    }

    /// Return `true` if the session buffer contains at least one complete DSDU, for consumption by the
    /// Matter transport stack.
    pub fn message_available(&self) -> bool {
        self.recv_window.buf_messages_ct > 0
    }

    /// Fetches the data of the first DSDU available in the buffer of the session.
    /// Returns the size of the fetched data.
    ///
    /// If there is no DSDU available, the method will return 0.
    pub fn fetch_message(&mut self, buf: &mut [u8]) -> Result<usize, NetworkError> {
        self.recv_window.fetch_message(buf)
    }

    pub fn process_rx(
        &mut self,
        gatt_mtu: Option<u16>,
        address: BtAddr,
        data: &[u8],
    ) -> Result<(), NetworkError> {
        let mut iter = data.iter();

        let hdr = BtpHdr::from((&mut iter).copied())?;

        if hdr.is_handshake() {
            if self.initiator {
                if self.is_established() {
                    warn!("RX handshake integrity failure: A Handshake Response after the session is established");
                    Err(NetworkErrorCode::InvalidData)?;
                }

                self.process_rx_handshake_resp(address, data)
            } else {
                // A client closes its session by unsubscribing from `C2`, and can
                // then start a new one on the same connection. So a Handshake
                // Request always starts afresh, also if the GATT peripheral did
                // not reset us on the unsubscription.
                self.reset();

                self.process_rx_handshake_req(gatt_mtu, address, data)
            }
        } else if self.initiator && !self.is_established() {
            // Before the handshake response, a data segment can only be left
            // over from an earlier session: BlueZ, for one, hands a new
            // subscriber the characteristic's current value, which is the last
            // segment of the previous session while it keeps the device.
            // Skip it, rather than fail the new session.
            warn!(
                "BTP: skipping a data segment from {} that came before the handshake response",
                address
            );

            Ok(())
        } else {
            self.process_rx_data(data)
        }
    }

    pub fn prep_tx_handshake(
        &mut self,
        gatt_mtu: Option<u16>,
        buf: &mut [u8],
    ) -> Result<usize, NetworkError> {
        if self.handshake_pending {
            let len = if self.initiator {
                self.prep_tx_handshake_req(gatt_mtu, buf)
            } else {
                self.prep_tx_handshake_resp(buf)
            }?;

            self.handshake_pending = false;

            Ok(len)
        } else {
            Ok(0)
        }
    }

    /// Process an incoming BTP segment of type Handshake Request, updating the state of the session accordingly.
    fn process_rx_handshake_req(
        &mut self,
        gatt_mtu: Option<u16>,
        address: BtAddr,
        data: &[u8],
    ) -> Result<(), NetworkError> {
        let mut iter = data.iter();

        let hdr = BtpHdr::from((&mut iter).copied())?;
        let payload = iter.as_slice();

        // Check received packet integrity, as per the Matter Core spec
        RecvWindow::check_handshake_integrity(&hdr)?;

        let req = HandshakeReq::from(payload.iter().copied())?;

        let version = BTP_VERSION;

        if !req.versions().any(|supported| supported == version) {
            warn!(
                "RX handshake integrity failure: The peer does not support BTP version {}",
                version
            );
            Err(NetworkErrorCode::InvalidData)?;
        }

        let mtu = if req.mtu == 0 {
            gatt_mtu
                .map(|g| g.clamp(MIN_MTU, MAX_MTU))
                .unwrap_or(MIN_MTU)
        } else if gatt_mtu.map(|gatt_mtu| gatt_mtu != req.mtu).unwrap_or(true) {
            let mtu = if self.strict_mtu_nego {
                // In the strict MTU negotiation mode, if we don't know our MTU or what we know
                // is not what the peer reports, we use the minimum MTU
                MIN_MTU
            } else {
                // Otherwise we take the smaller of our MTU and what the peer reports, as the
                // Matter spec asks; never below the minimum MTU, whatever the peer reports
                min(req.mtu, gatt_mtu.unwrap_or(MIN_MTU)).clamp(MIN_MTU, MAX_MTU)
            };

            if let Some(gatt_mtu) = gatt_mtu {
                info!(
                    "MTU mismatch: GATT MTU: {}, BTP MTU: {}, will use MTU: {}",
                    gatt_mtu, req.mtu, mtu
                );
            }

            mtu
        } else {
            // Used MTU should be within the allowed range
            req.mtu.clamp(MIN_MTU, MAX_MTU)
        };

        // Remove the header as we need to report back the payload MTU
        // and we'll use the payload MTU anyway for all operations
        let mtu = mtu - GATT_HEADER_SIZE as u16;

        // Make sure we are using a window size that would allow us to receive at least one full BTP SDU
        // TODO: Revisit the mtu and window_size computations
        let window_size = min(req.window_size, Self::initial_window_size(mtu));

        // The peer could not even receive the Handshake Response
        if window_size == 0 {
            warn!("RX handshake integrity failure: Window size 0");
            Err(NetworkErrorCode::InvalidData)?;
        }

        debug!("\n>>RCV (BTP IO) {} [{}]\n      HANDSHAKE REQ {:?}\nSelected version: {}, MTU: {}, window size: {}", address, hdr, req, version, mtu, window_size);

        self.setup(address, version, mtu, window_size);

        Ok(())
    }

    /// Process an incoming BTP segment of type Handshake Response, updating the state of the session accordingly.
    fn process_rx_handshake_resp(
        &mut self,
        address: BtAddr,
        data: &[u8],
    ) -> Result<(), NetworkError> {
        let mut iter = data.iter();

        let hdr = BtpHdr::from((&mut iter).copied())?;
        let payload = iter.as_slice();

        // Check received packet integrity, as per the Matter Core spec
        RecvWindow::check_handshake_integrity(&hdr)?;

        let resp = HandshakeResp::from(payload.iter().copied())?;

        debug!("\n>>RCV (BTP IO) {} [{}]\n      HANDSHAKE RESP {:?}\nSelected version: {}, MTU: {}, window size: {}", address, hdr, resp, resp.version, resp.mtu, resp.window_size);

        if resp.window_size == 0 {
            warn!("RX handshake integrity failure: Window size 0");
            Err(NetworkErrorCode::InvalidData)?;
        }

        // The same payload MTU range as when we are the one that selects it
        if resp.mtu < MIN_MTU - GATT_HEADER_SIZE as u16 {
            warn!(
                "RX handshake integrity failure: MTU {} is too small",
                resp.mtu
            );
            Err(NetworkErrorCode::InvalidData)?;
        }

        let mtu = min(resp.mtu, MAX_MTU - GATT_HEADER_SIZE as u16);

        self.setup(address, resp.version, mtu, resp.window_size);

        Ok(())
    }

    /// Process an incoming BTP segment of a regular data or ACK type, updating the state of the session accordingly.
    fn process_rx_data(&mut self, data: &[u8]) -> Result<(), NetworkError> {
        let mut iter = data.iter();

        let hdr = BtpHdr::from((&mut iter).copied())?;
        let payload = iter.as_slice();

        debug!(
            "\n>>RCV (BTP IO) {} [{}]\n      READ {}B",
            self.address,
            hdr,
            payload.len()
        );

        self.recv_window.accept_incoming(&hdr, payload, self.mtu)?;
        self.send_window.accept_incoming(&hdr)?;

        Ok(())
    }

    /// Prepare a BTP segment to be sent as a response to a Handshake Request message.
    fn prep_tx_handshake_req(
        &mut self,
        gatt_mtu: Option<u16>,
        buf: &mut [u8],
    ) -> Result<usize, NetworkError> {
        let mtu = gatt_mtu
            .map(|g| g.clamp(MIN_MTU, MAX_MTU))
            .unwrap_or(MIN_MTU);
        let window_size = Self::initial_window_size(mtu - GATT_HEADER_SIZE as u16);

        let req = HandshakeReq {
            versions: BTP_VERSION as u32,
            mtu,
            window_size,
        };

        let mut wb = WriteBuf::new(buf);

        let mut hdr = BtpHdr::new();
        hdr.set_handshake();
        hdr.set_opcode(Some(0x6c));

        debug!(
            "\n<<SND (BTP IO) {} [{}]\n      HANDSHAKE REQ {:?}",
            self.address, hdr, req
        );

        hdr.encode(&mut wb)?;
        req.encode(&mut wb)?;

        // NOTE: unlike the Handshake *Response* (and unlike regular data), we do
        // NOT `post_send()` here. As the initiator, the send window does not exist
        // yet at request time - it is established from the peer's Handshake
        // Response in `process_rx_handshake_resp` -> `setup()`. A `post_send()` on
        // the still-zero window would underflow `level` (0 - 1). The handshake
        // request is a pre-window control frame; flow control begins only once the
        // window is negotiated.

        Ok(wb.get_tail())
    }

    /// Prepare a BTP segment to be sent as a response to a Handshake Request message.
    fn prep_tx_handshake_resp(&mut self, buf: &mut [u8]) -> Result<usize, NetworkError> {
        let resp = HandshakeResp {
            version: self.version,
            mtu: self.mtu,
            window_size: self.window_size,
        };

        let mut wb = WriteBuf::new(buf);

        let mut hdr = BtpHdr::new();
        hdr.set_handshake();
        hdr.set_opcode(Some(0x6c));

        debug!(
            "\n<<SND (BTP IO) {} [{}]\n      HANDSHAKE RESP {:?}",
            self.address, hdr, resp
        );

        hdr.encode(&mut wb)?;
        resp.encode(&mut wb)?;

        self.send_window.post_send();

        Ok(wb.get_tail())
    }

    /// Prepare a BTP segment to be sent as a regular data or a standalone ACK message.
    /// The data to be sent will be "chopped off" from the provided `data` slice, starting from offset `offset`.
    ///
    /// When the `data` slice is empty, the method will prepare a standalone ACK message.
    ///
    /// The method will return `None` if the session is not in a state where it can send data (i.e. send window full).
    /// In case the session is in a state where it can send data, the method will return the slice of the input `buf`
    /// filled with the binary BTP segment, and the new offset.
    pub fn prep_tx_data(
        &mut self,
        data: &[u8],
        offset: &mut usize,
        buf: &mut [u8],
    ) -> Result<usize, NetworkError> {
        if self.send_window.is_full(&self.recv_window) {
            return Ok(0);
        }

        let mut hdr = BtpHdr::new();

        hdr.set_seq(Some(self.send_window.next_seq_num()));
        hdr.set_ack(self.recv_window.pending_ack());

        let segment_data = if !data.is_empty() {
            // Enhance to a data packet

            if *offset == 0 {
                hdr.set_msg_len(Some(data.len() as u16));
            } else {
                hdr.set_continue();
            }

            let remaining_data = &data[*offset..];

            let max_payload_len = self.mtu as usize - hdr.len();

            let chunk_end = min(remaining_data.len(), max_payload_len);

            if chunk_end == remaining_data.len() {
                hdr.set_final();
            }

            &remaining_data[..chunk_end]
        } else {
            // ACK packet

            &[]
        };

        let mut wb = WriteBuf::new(buf);

        hdr.encode(&mut wb)?;
        wb.append(segment_data)?;

        debug!(
            "\n<<SND (BTP IO) {} [{}]\n      WRITE {}B",
            self.address,
            hdr,
            segment_data.len()
        );

        self.send_window.post_send();
        self.recv_window.post_send();

        let len = wb.get_tail();

        *offset += segment_data.len();

        Ok(len)
    }

    fn initial_window_size(mtu: u16) -> u8 {
        min(MAX_MESSAGE_SIZE as u16 / mtu / 2, 255) as _
    }
}
