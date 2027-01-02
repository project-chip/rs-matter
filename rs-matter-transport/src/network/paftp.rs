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

//! An implementation of the Matter PAFTP protocol, which carries Matter messages over
//! Wi-Fi Public Action Frames (PAF), using Wi-Fi Unsynchronized Service Discovery (USD).

use core::future::Future;
use core::pin::pin;

use session::{
    Session, PAFTP_ACK_SEND_TIMEOUT_SECS, PAFTP_ACK_TIMEOUT_SECS, PAFTP_CONN_RSP_TIMEOUT_SECS,
};

use crate::network::{
    Address, NetworkError, NetworkErrorCode, NetworkReceive, NetworkSend, PafAddr,
    MAX_TX_PACKET_SIZE,
};
use crate::utils::futures::{select, Either};
use crate::utils::init::{init, Init};
use crate::utils::storage::Vec;
use crate::utils::sync::blocking::Mutex;
use crate::utils::sync::Notification;
use crate::utils::timers::{Instant, Timer};

mod session;
// PAF over the D-Bus API of wpa-supplicant
#[cfg(all(feature = "zbus", unix))]
pub mod wpa_supp;

/// The maximum size of a PAFTP segment, including its header.
pub const MAX_PAFTP_SEGMENT_SIZE: usize = 350;

/// How long a sender waits for the message before its own to be taken.
const SEND_TIMEOUT_SECS: u8 = 30;

/// An implementation of the Matter PAFTP protocol, for one session at a time.
///
/// PAFTP is nearly the same protocol as BTP, except that it handles packets which arrive
/// out of order or twice, and that its packets are not tied to a connection: anybody can
/// send us one.
///
/// This type does not talk to the Wi-Fi radio. That is the job of a platform-specific
/// driver, which publishes or discovers the Matter service, and then calls:
/// - [`Paftp::connect`], as the subscriber (i.e. rs-matter is the Commissioner), with the
///   address of the discovered device. The publisher (i.e. rs-matter is the Accessory) has
///   nothing to call, as it waits for the peer to start the session.
/// - [`Paftp::process_incoming`], for each packet received
/// - [`Paftp::process_outgoing`], when [`Paftp::wait_outgoing`] returns, until there is
///   nothing more to send
/// - [`Paftp::reset`], when [`Paftp::wait_timeout`] returns, or when the service is no
///   longer published or subscribed to
pub struct Paftp {
    inner: Mutex<PaftpInner>,
    /// Notified when there might be a message to receive
    recv_notif: Notification,
    /// Notified when there might be room for a message to send
    send_notif: Notification,
    /// Notified when there might be a packet for the peer
    outg_notif: Notification,
}

impl Paftp {
    /// Construct a new PAFTP instance.
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(PaftpInner::new()),
            recv_notif: Notification::new(),
            send_notif: Notification::new(),
            outg_notif: Notification::new(),
        }
    }

    /// Create an in-place initializer for a PAFTP instance.
    pub fn init() -> impl Init<Self> {
        init!(Self {
            inner <- Mutex::init(PaftpInner::init()),
            recv_notif <- Notification::init(),
            send_notif <- Notification::init(),
            outg_notif <- Notification::init(),
        })
    }

    /// Close the session, if any, and drop the message which is not sent yet.
    /// The instance then waits for a peer to start a new session.
    pub fn reset(&self) {
        self.inner.lock(|inner| inner.reset());

        self.notify();
    }

    /// Start a session with a discovered peer, as the subscriber.
    ///
    /// This closes the current session, if any. A message which is already waiting to be
    /// sent to that same peer is kept.
    pub fn connect(&self, peer: PafAddr) {
        self.inner.lock(|inner| {
            inner.session.connect(peer);
            inner.outgoing.restart_for(peer);
        });

        self.notify();
    }

    /// Whether the handshake with this peer is over.
    pub fn is_session_established(&self, peer: PafAddr) -> bool {
        self.inner
            .lock(|inner| inner.session.is_established() && inner.session.peer() == Some(peer))
    }

    /// Whether there is a session, even if its handshake is not over.
    pub fn has_session(&self) -> bool {
        self.inner.lock(|inner| inner.session.peer().is_some())
    }

    /// Set the timeouts after which an ACK is sent, and after which the session times out
    /// when the peer does not send one.
    #[cfg(test)]
    fn set_timeouts(&self, ack_send_timeout_secs: u8, ack_timeout_secs: u8) {
        self.inner.lock(|inner| {
            inner.ack_send_timeout_secs = ack_send_timeout_secs;
            inner.ack_timeout_secs = ack_timeout_secs;
        });
    }

    /// Whether the peer of the session stopped answering.
    pub fn timeout(&self) -> bool {
        self.inner.lock(|inner| {
            inner.session.is_timed_out(
                Instant::now(),
                PAFTP_CONN_RSP_TIMEOUT_SECS,
                inner.ack_timeout_secs,
            )
        })
    }

    /// Wait until the peer of the session stops answering.
    pub async fn wait_timeout(&self) {
        const TIMEOUT_CHECK_SECS: u64 = 2;

        while !self.timeout() {
            Timer::after_secs(TIMEOUT_CHECK_SECS).await;
        }
    }

    /// Process a packet received from `peer`.
    ///
    /// Packets which are not for the current session are skipped.
    ///
    /// # Returns
    /// - As the publisher, always `Ok`: when the peer breaks the protocol, the session is
    ///   closed, and a new one can be started.
    /// - As the subscriber, `Err` when the peer breaks the protocol. The session is closed
    ///   then too.
    pub fn process_incoming(&self, peer: PafAddr, data: &[u8]) -> Result<(), NetworkError> {
        let result = self.inner.lock(|inner| inner.process_incoming(peer, data));

        self.notify();

        result
    }

    /// Write the next packet to send to `buf`, whose size should be at least
    /// [`MAX_PAFTP_SEGMENT_SIZE`].
    ///
    /// Returns the length of the packet and the peer to send it to, or `None` if there is
    /// nothing to send for now.
    pub fn process_outgoing(
        &self,
        buf: &mut [u8],
    ) -> Result<Option<(usize, PafAddr)>, NetworkError> {
        let (result, can_send) = self.inner.lock(|inner| {
            let result = inner.process_outgoing(buf);

            (result, inner.outgoing.data.is_empty())
        });

        if can_send {
            self.send_notif.notify();
        }

        result
    }

    /// Wait until there might be a packet to send with [`Paftp::process_outgoing`].
    pub async fn wait_outgoing(&self) {
        // So that the ACKs which are due are sent
        const ACK_CHECK_SECS: u64 = 1;

        select(self.outg_notif.wait(), Timer::after_secs(ACK_CHECK_SECS)).await;
    }

    /// Wait until there is a message to receive.
    pub async fn wait_available(&self) -> Result<(), NetworkError> {
        while !self.inner.lock(|inner| inner.session.message_available()) {
            self.recv_notif.wait().await;
        }

        Ok(())
    }

    /// Receive a message, waiting for one if necessary.
    ///
    /// Returns the length of the message, and the peer it comes from.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<(usize, PafAddr), NetworkError> {
        loop {
            if let Some(result) = self.inner.lock(|inner| inner.recv(buf))? {
                // The ACKs are held until the message is taken
                self.outg_notif.notify();

                break Ok(result);
            }

            self.recv_notif.wait().await;
        }
    }

    /// Send a message to `peer`.
    ///
    /// Returns once the message is buffered. Fails if the message before it is not taken in
    /// time, which means that there is no session to send it with. That message is dropped.
    pub fn send<'a>(
        &'a self,
        data: &'a [u8],
        peer: PafAddr,
    ) -> impl Future<Output = Result<(), NetworkError>> + 'a {
        self.send_to_addr(data, Some(peer))
    }

    /// As [`Paftp::send`], failing with `NoNetworkInterface` when there is no peer address.
    async fn send_to_addr(&self, data: &[u8], peer: Option<PafAddr>) -> Result<(), NetworkError> {
        let peer = peer.ok_or(NetworkErrorCode::NoNetworkInterface)?;

        let mut timeout = pin!(Timer::after_secs(SEND_TIMEOUT_SECS as u64));

        loop {
            if self.inner.lock(|inner| inner.send(data, peer))? {
                self.outg_notif.notify();

                break Ok(());
            }

            if let Either::Second(()) = select(self.send_notif.wait(), &mut timeout).await {
                warn!("PAFTP: the message before was not taken in time, dropping it");

                self.inner.lock(|inner| inner.outgoing.reset());

                break Err(NetworkErrorCode::ResourceExhausted.into());
            }
        }
    }

    fn notify(&self) {
        self.recv_notif.notify();
        self.send_notif.notify();
        self.outg_notif.notify();
    }
}

impl Default for Paftp {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkSend for &Paftp {
    fn send_to(
        &mut self,
        data: &[u8],
        addr: Address,
    ) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).send_to_addr(data, addr.paf())
    }
}

impl NetworkReceive for &Paftp {
    fn wait_available(&mut self) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).wait_available()
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        (*self)
            .recv(buffer)
            .await
            .map(|(len, peer)| (len, Address::Paf(peer)))
    }
}

impl NetworkSend for Paftp {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), NetworkError> {
        (&*self).send_to(data, addr).await
    }
}

impl NetworkReceive for Paftp {
    fn wait_available(&mut self) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).wait_available()
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        (&*self).recv_from(buffer).await
    }
}

/// The state behind the mutex of [`Paftp`].
struct PaftpInner {
    session: Session,
    outgoing: OutgoingMessage,
    ack_send_timeout_secs: u8,
    ack_timeout_secs: u8,
}

impl PaftpInner {
    const fn new() -> Self {
        Self {
            session: Session::new(),
            outgoing: OutgoingMessage::new(),
            ack_send_timeout_secs: PAFTP_ACK_SEND_TIMEOUT_SECS,
            ack_timeout_secs: PAFTP_ACK_TIMEOUT_SECS,
        }
    }

    fn init() -> impl Init<Self> {
        init!(Self {
            session <- Session::init(),
            outgoing <- OutgoingMessage::init(),
            ack_send_timeout_secs: PAFTP_ACK_SEND_TIMEOUT_SECS,
            ack_timeout_secs: PAFTP_ACK_TIMEOUT_SECS,
        })
    }

    fn reset(&mut self) {
        self.session.reset();
        self.outgoing.reset();
    }

    fn process_incoming(&mut self, peer: PafAddr, data: &[u8]) -> Result<(), NetworkError> {
        let subscriber = self.session.is_subscriber();

        match self.session.process_rx(peer, data) {
            Ok(new_session) => {
                if new_session {
                    // What an earlier session left unsent is not for this one
                    self.outgoing.reset();
                }

                Ok(())
            }
            Err(err) => {
                warn!(
                    "PAFTP: closing the session with {} after a bad packet, error code {:?}",
                    peer,
                    err.code()
                );

                self.reset();

                if subscriber {
                    Err(err)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn process_outgoing(
        &mut self,
        buf: &mut [u8],
    ) -> Result<Option<(usize, PafAddr)>, NetworkError> {
        let Some(peer) = self.session.peer() else {
            return Ok(None);
        };

        if let Some(len) = self.session.prep_tx_handshake(buf)? {
            return Ok(Some((len, peer)));
        }

        if !self.session.is_established() {
            // The message waits for the end of the handshake
            return Ok(None);
        }

        if !self.outgoing.data.is_empty() {
            if self.outgoing.peer == peer {
                let len = self.session.prep_tx_data(
                    &self.outgoing.data,
                    &mut self.outgoing.offset,
                    buf,
                )?;

                if let Some(len) = len {
                    if self.outgoing.offset == self.outgoing.data.len() {
                        self.outgoing.reset();
                    }

                    return Ok(Some((len, peer)));
                }
            } else {
                // For the peer of an earlier session
                self.outgoing.reset();
            }
        }

        if self
            .session
            .is_ack_due(Instant::now(), self.ack_send_timeout_secs)
        {
            let len = self.session.prep_tx_data(&[], &mut 0, buf)?;

            return Ok(len.map(|len| (len, peer)));
        }

        Ok(None)
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, PafAddr)>, NetworkError> {
        let Some(peer) = self.session.peer() else {
            return Ok(None);
        };

        Ok(self.session.fetch_message(buf)?.map(|len| (len, peer)))
    }

    /// Returns `false` if another message is still waiting to be sent.
    fn send(&mut self, data: &[u8], peer: PafAddr) -> Result<bool, NetworkError> {
        if data.is_empty() || data.len() > MAX_TX_PACKET_SIZE {
            Err(NetworkErrorCode::BufferTooSmall)?;
        }

        if !self.outgoing.data.is_empty() {
            return Ok(false);
        }

        self.outgoing.peer = peer;
        self.outgoing.offset = 0;
        // The length is checked above
        unwrap!(self.outgoing.data.extend_from_slice(data));

        Ok(true)
    }
}

/// The message being sent. There is none if `data` is empty.
struct OutgoingMessage {
    peer: PafAddr,
    data: Vec<u8, MAX_TX_PACKET_SIZE>,
    /// How much of `data` is sent already
    offset: usize,
}

impl OutgoingMessage {
    const fn new() -> Self {
        Self {
            peer: PafAddr::new(),
            data: Vec::new(),
            offset: 0,
        }
    }

    fn init() -> impl Init<Self> {
        init!(Self {
            peer: PafAddr::new(),
            data <- Vec::init(),
            offset: 0,
        })
    }

    fn reset(&mut self) {
        self.peer = PafAddr::new();
        self.data.clear();
        self.offset = 0;
    }

    /// Prepare for a new session with `peer`, keeping only a message for that peer of which
    /// nothing is sent yet.
    fn restart_for(&mut self, peer: PafAddr) {
        if self.peer != peer || self.offset > 0 {
            self.reset();
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod test {
    extern crate std;

    use std::vec::Vec as StdVec;

    use super::*;
    use crate::utils::futures::block_on;

    const PEER: PafAddr = PafAddr {
        mac: [1, 2, 3, 4, 5, 6],
        id: 1,
        peer_id: 7,
    };

    const OTHER_PEER: PafAddr = PafAddr { peer_id: 8, ..PEER };

    /// The Handshake Request of the C++ SDK: version 4, MTU 350, window 6
    const REQ: &[u8] = &[0x65, 0x6c, 0x04, 0, 0, 0, 0x5e, 0x01, 6];

    fn incoming(paftp: &Paftp, data: &[u8]) {
        paftp.process_incoming(PEER, data).unwrap();
    }

    fn outgoing(paftp: &Paftp) -> Option<StdVec<u8>> {
        let mut buf = [0; MAX_PAFTP_SEGMENT_SIZE];

        paftp
            .process_outgoing(&mut buf)
            .unwrap()
            .map(|(len, _)| buf[..len].to_vec())
    }

    fn expect_outgoing(paftp: &Paftp, data: &[u8]) {
        assert_eq!(outgoing(paftp).as_deref(), Some(data));
    }

    fn expect_recv(paftp: &Paftp, data: &[u8]) {
        let mut buf = [0; 2048];

        assert!(paftp.inner.lock(|inner| inner.session.message_available()));
        let (len, peer) = block_on(paftp.recv(&mut buf)).unwrap();

        assert_eq!(peer, PEER);
        assert_eq!(&buf[..len], data);
    }

    /// An instance in the publisher role with a session, whose window is 4
    fn publisher() -> Paftp {
        let paftp = Paftp::new();

        incoming(&paftp, REQ);
        expect_outgoing(&paftp, &[0x65, 0x6c, 4, 0x5e, 0x01, 4]);
        assert!(paftp.is_session_established(PEER));

        paftp
    }

    /// An instance in the subscriber role with a session, whose window is 4
    fn subscriber() -> Paftp {
        let paftp = Paftp::new();

        paftp.connect(PEER);
        expect_outgoing(&paftp, &[0x65, 0x6c, 4, 0, 0, 0, 0x5e, 0x01, 4]);
        assert!(!paftp.is_session_established(PEER));

        incoming(&paftp, &[0x65, 0x6c, 4, 0x5e, 0x01, 4]);
        assert!(paftp.is_session_established(PEER));

        paftp
    }

    #[test]
    fn handshake_as_publisher() {
        // No MTU: the default one; a smaller MTU allows for a larger window
        for (mtu, window, resp_mtu, resp_window) in [
            (350_u16, 6, 350_u16, 4),
            (0, 6, 350, 4),
            (1000, 3, 350, 3),
            (100, 200, 100, 6),
        ] {
            let paftp = Paftp::new();

            let [lo, hi] = mtu.to_le_bytes();
            incoming(&paftp, &[0x65, 0x6c, 4, 0, 0, 0, lo, hi, window]);

            let [lo, hi] = resp_mtu.to_le_bytes();
            expect_outgoing(&paftp, &[0x65, 0x6c, 4, lo, hi, resp_window]);
        }
    }

    #[test]
    fn bad_handshake_requests_are_skipped() {
        let paftp = publisher();

        for req in [
            // Nothing, too short, version 5 only, MTU 5, window 2, with an ending flag missing
            &[][..],
            &[0x65, 0x6c, 4],
            &[0x65, 0x6c, 5, 0, 0, 0, 0x5e, 0x01, 6],
            &[0x65, 0x6c, 4, 0, 0, 0, 5, 0, 6],
            &[0x65, 0x6c, 4, 0, 0, 0, 0x5e, 0x01, 2],
            &[0x61, 0x6c, 4, 0, 0, 0, 0x5e, 0x01, 6],
        ] {
            paftp.process_incoming(OTHER_PEER, req).unwrap();
            assert_eq!(outgoing(&paftp), None);
        }

        assert!(paftp.is_session_established(PEER));
    }

    #[test]
    fn bad_handshake_responses_fail() {
        for resp in [
            &[0x65, 0x6c, 4][..],
            &[0x65, 0x6c, 5, 0x5e, 0x01, 4],
            &[0x65, 0x6c, 4, 0x5f, 0x01, 4],
            &[0x65, 0x6c, 4, 5, 0, 4],
            &[0x65, 0x6c, 4, 0x5e, 0x01, 2],
            &[0x65, 0x6c, 4, 0x5e, 0x01, 5],
        ] {
            let paftp = Paftp::new();
            paftp.connect(PEER);
            outgoing(&paftp).unwrap();

            assert!(paftp.process_incoming(PEER, resp).is_err());
            assert!(!paftp.is_session_established(PEER));
        }
    }

    #[test]
    fn duplicate_and_new_handshakes() {
        let paftp = publisher();

        // The same attempt again
        incoming(&paftp, REQ);
        assert_eq!(outgoing(&paftp), None);
        assert!(paftp.is_session_established(PEER));

        // Another one replaces the session
        paftp.process_incoming(OTHER_PEER, REQ).unwrap();
        outgoing(&paftp).unwrap();
        assert!(!paftp.is_session_established(PEER));
        assert!(paftp.is_session_established(OTHER_PEER));
    }

    #[test]
    fn short_messages() {
        let paftp = publisher();

        incoming(&paftp, &[0x0d, 0, 0, 3, 0, 1, 2, 3]);
        expect_recv(&paftp, &[1, 2, 3]);

        // The answer carries the ACK
        block_on(paftp.send(&[4, 5], PEER)).unwrap();
        expect_outgoing(&paftp, &[0x0d, 0, 1, 2, 0, 4, 5]);
        assert_eq!(outgoing(&paftp), None);
    }

    #[test]
    fn subscriber_acks_the_handshake_response() {
        let paftp = subscriber();

        block_on(paftp.send(&[1], PEER)).unwrap();
        expect_outgoing(&paftp, &[0x0d, 0, 0, 1, 0, 1]);

        incoming(&paftp, &[0x0d, 0, 1, 1, 0, 2]);
        expect_recv(&paftp, &[2]);
    }

    #[test]
    fn a_message_waits_for_the_handshake() {
        let paftp = Paftp::new();

        block_on(paftp.send(&[1], PEER)).unwrap();
        assert_eq!(outgoing(&paftp), None);

        paftp.connect(PEER);
        outgoing(&paftp).unwrap();
        assert_eq!(outgoing(&paftp), None);

        incoming(&paftp, &[0x65, 0x6c, 4, 0x5e, 0x01, 4]);
        expect_outgoing(&paftp, &[0x0d, 0, 0, 1, 0, 1]);
    }

    /// Segments which arrive out of order, or several times
    #[test]
    fn reordered_segments() {
        let paftp = publisher();

        incoming(&paftp, &[0x06, 2, 5]);
        incoming(&paftp, &[0x06, 2, 5]);
        incoming(&paftp, &[0x02, 1, 3, 4]);
        assert!(!paftp.inner.lock(|inner| inner.session.message_available()));

        incoming(&paftp, &[0x09, 0, 0, 5, 0, 1, 2]);
        incoming(&paftp, &[0x09, 0, 0, 5, 0, 1, 2]);
        expect_recv(&paftp, &[1, 2, 3, 4, 5]);

        // The window is nearly used up, so the ACK is sent at once
        expect_outgoing(&paftp, &[0x08, 2, 1]);
    }

    #[test]
    fn segments_of_others_are_skipped() {
        let paftp = publisher();

        for data in [&[0x05, 0, 1, 0, 9][..], &[0x07, 0, 9], &[0x05]] {
            paftp.process_incoming(OTHER_PEER, data).unwrap();
        }

        incoming(&paftp, &[0x0d, 0, 0, 1, 0, 1]);
        expect_recv(&paftp, &[1]);
    }

    #[test]
    fn bad_segments_close_the_session() {
        for data in [
            // A continuation without a beginning
            &[0x06, 0, 1][..],
            // More, and less data than announced
            &[0x05, 0, 1, 0, 1, 2],
            &[0x05, 0, 3, 0, 1, 2],
            // A length of 0, and one over the maximum
            &[0x05, 0, 0, 0],
            &[0x01, 0, 0xff, 0xff, 1],
            // No flags, an opcode, an ACK with a payload, no sequence number
            &[0x00, 0, 1],
            &[0x25, 0x6c, 0, 1, 0, 1],
            &[0x08, 0, 0, 1],
            &[0x05],
        ] {
            let paftp = publisher();
            incoming(&paftp, data);
            assert!(!paftp.is_session_established(PEER), "{data:?}");

            let paftp = subscriber();
            let mut data = data.to_vec();
            // The first segment of the publisher is 1
            match data[0] {
                0x05 if data.len() == 1 => (),
                0x25 | 0x08 => data[2] = 1,
                _ => data[1] = 1,
            }
            assert!(paftp.process_incoming(PEER, &data).is_err(), "{data:?}");
            assert!(!paftp.is_session_established(PEER));
        }
    }

    /// An ACK for a segment never sent does not close the session, nor changes the window
    #[test]
    fn bad_acks_are_ignored() {
        let paftp = publisher();

        incoming(&paftp, &[0x0d, 9, 0, 1, 0, 1]);
        expect_recv(&paftp, &[1]);
        assert_eq!(
            paftp.inner.lock(|inner| inner.session.send_level()),
            3,
            "the Handshake Response is not acknowledged"
        );
    }

    /// The last place in the window of the peer is for a segment with an ACK
    #[test]
    fn full_window() {
        let paftp = publisher();

        block_on(paftp.send(&[7; 1200], PEER)).unwrap();

        // The Handshake Response took one place
        assert_eq!(outgoing(&paftp).unwrap()[..4], [0x01, 1, 0xb0, 0x04]);
        assert_eq!(outgoing(&paftp).unwrap()[..2], [0x02, 2]);
        assert_eq!(outgoing(&paftp), None);

        incoming(&paftp, &[0x08, 2, 0]);
        assert_eq!(outgoing(&paftp).unwrap()[..3], [0x0a, 0, 3]);
        assert_eq!(outgoing(&paftp).unwrap()[..2], [0x06, 4]);
    }

    #[test]
    fn timeouts() {
        let paftp = publisher();
        paftp.set_timeouts(1, 2);

        incoming(&paftp, &[0x0d, 0, 0, 1, 0, 1]);
        expect_recv(&paftp, &[1]);
        assert_eq!(outgoing(&paftp), None);

        block_on(Timer::after_millis(1100));
        expect_outgoing(&paftp, &[0x08, 0, 1]);
        assert!(!paftp.timeout());

        block_on(paftp.wait_timeout());
        assert!(paftp.timeout());

        paftp.reset();
        assert!(!paftp.timeout());

        // A Handshake Request that nobody answers
        paftp.connect(PEER);
        outgoing(&paftp).unwrap();
        assert!(!paftp.timeout());

        // It has a timeout of its own, longer than the one for the ACKs here
        block_on(Timer::after_millis(2100));
        assert!(!paftp.timeout());

        block_on(Timer::after_millis(3000));
        assert!(paftp.timeout());
    }

    /// Both roles exchange large messages at once, over a link that reorders and repeats
    /// the packets
    #[test]
    fn exchange_over_a_bad_link() {
        const SUB_ADDR: PafAddr = OTHER_PEER;
        const MESSAGES: usize = 100;

        let publ = Paftp::new();
        let sub = Paftp::new();
        // All ACKs without waiting for data, as nothing waits here
        publ.set_timeouts(0, 200);
        sub.set_timeouts(0, 200);
        sub.connect(PEER);

        let mut seed = 12345_u32;
        let mut random = move |max: usize| {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            (seed >> 16) as usize % max
        };

        let message = |from: u8, index: usize| -> StdVec<u8> {
            (0..1 + (index * 97) % MAX_TX_PACKET_SIZE)
                .map(|pos| (pos + index) as u8 ^ from)
                .collect()
        };

        // The packets under way to each side
        let mut links: [StdVec<StdVec<u8>>; 2] = Default::default();
        let sides = [(&publ, SUB_ADDR), (&sub, PEER)];
        let mut sent = [0; 2];
        let mut received = [0; 2];

        // As in Matter, the publisher only speaks once spoken to: a segment which overtakes the
        // Handshake Response is lost

        for _ in 0..1_000_000 {
            if received == [MESSAGES; 2] {
                break;
            }

            let side = random(2);
            let (paftp, peer) = sides[side];

            match random(4) {
                0 if sent[side] < MESSAGES && (side == 1 || received[0] > 0) => {
                    let data = message(side as u8, sent[side]);

                    if paftp.inner.lock(|inner| inner.send(&data, peer)).unwrap() {
                        sent[side] += 1;
                    }
                }
                1 => {
                    if let Some(packet) = outgoing(paftp) {
                        if random(10) == 0 {
                            links[1 - side].push(packet.clone());
                        }
                        links[1 - side].push(packet);
                    }
                }
                2 if !links[side].is_empty() => {
                    // Any of the packets under way
                    let index = random(links[side].len());
                    let packet = links[side].remove(index);

                    paftp.process_incoming(peer, &packet).unwrap();
                }
                3 => {
                    let mut buf = [0; 2048];

                    if let Some((len, from)) =
                        paftp.inner.lock(|inner| inner.recv(&mut buf)).unwrap()
                    {
                        assert_eq!(from, peer);
                        assert_eq!(buf[..len], message(1 - side as u8, received[side]));
                        received[side] += 1;
                    }
                }
                _ => (),
            }
        }

        assert_eq!(received, [MESSAGES; 2]);
    }
}
