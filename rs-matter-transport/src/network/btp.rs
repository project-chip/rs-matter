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

//! An implementation of the Matter BTP protocol over BLE, using GATT as the underlying transport.

use core::future::Future;
use core::pin::pin;

use session::{BTP_ACK_SEND_TIMEOUT_SECS, BTP_CONN_IDLE_TIMEOUT_SECS};

use crate::network::btp::session::Session;
use crate::network::{Address, BtAddr, NetworkReceive, NetworkSend, MAX_TX_PACKET_SIZE};
use crate::network::{NetworkError, NetworkErrorCode};
use crate::utils::futures::{select, Either};
use crate::utils::init::{init, Init};
use crate::utils::storage::Vec;
use crate::utils::sync::blocking::Mutex;
use crate::utils::sync::Notification;
use crate::utils::timers::{Instant, Timer};

pub use gatt::*;

mod gatt;
pub(crate) mod session;

/// The maximum size of a BTP segment.
pub(crate) const MAX_BTP_SEGMENT_SIZE: usize = 244;
/// The size of the GATT header. `MAX_BTP_SEGMENT_SIZE` + `GATT_HEADER_SIZE` is 247 bytes, which is the maximum ATT MTU size supported by the BTP protocol.
pub(crate) const GATT_HEADER_SIZE: usize = 3;

/// The minimum MTU that can be used as per specification.
pub(crate) const MIN_MTU: u16 = (20 + GATT_HEADER_SIZE) as u16;
/// The maximum MTU that can be used as per specification.
pub(crate) const MAX_MTU: u16 = (MAX_BTP_SEGMENT_SIZE + GATT_HEADER_SIZE) as u16;

/// An implementation of the Matter BTP protocol.
/// This is a low-level protocol that is used to send and receive Matter messages over BLE.
///
/// For the BTP protocol to function, it is expected that a GATT Peripheral (or a GATT Central, when rs-matter plays the Controller role)
/// is setup in some OS-specific way by the user, where the GATT peripheral app is configured to contain the C1 and C2 characteristics
/// on a service with the the Matter Service UUID.
///
/// The OS-specific GATT Peripheral or Central is supposed to call the following two methods:
///
/// - For the case where we take the GATT Peripheral role (i.e. rs-matter is the Accessory/Device, and BTP is initialized with `Btp::set_initiator(false)`):
///   - `Btp::process_incoming` - when a GATT Write request is received on the C1 characteristic
///   - `Btp::process_outgoing` - periodically and when `Btp::wait_outgoing` is notified, to check if there is any data to send to the peer
///     The data is to be send via a GATT indication on the C2 characteristic.
///
/// - For the case where we take the GATT Central role (i.e. rs-matter is the Controller, and BTP is initialized with `Btp::set_initiator(true)`):
///   - `Btp::process_incoming` - when a GATT indication is received on the C2 characteristic
///   - `Btp::process_outgoing` - periodically and when `Btp::wait_outgoing` is notified, to check if there is any data to send to the peer
///     The data is to be send via a GATT Write request on the C1 characteristic.
pub struct Btp {
    /// The inner state of the BTP protocol, containing the session state, the outgoing SDU buffer, and the timeouts configuration.
    inner: Mutex<BtpInner>,
    /// Notification triggered when (potentially!) a new Matter packet (BTP SDU) is assembled and available for processing.
    recv_notif: Notification,
    /// Notification triggered when (potentially!) there is now space for buffering a new outgoing Matter packet (BTP SDU).
    send_notif: Notification,
    /// Notification triggered when (potentially!) there is new outgoing data to be sent to the peer, which can be either a handshake packet or a BTP SDU segment.
    outg_notif: Notification,
}

impl Btp {
    /// Construct a new BTP instance.
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(BtpInner::new()),
            recv_notif: Notification::new(),
            send_notif: Notification::new(),
            outg_notif: Notification::new(),
        }
    }

    /// Create an in-place initializer for a BTP instance.
    pub fn init() -> impl Init<Self> {
        init!(Self {
            inner <- Mutex::init(BtpInner::init()),
            recv_notif <- Notification::init(),
            send_notif <- Notification::init(),
            outg_notif <- Notification::init(),
        })
    }

    /// Reset the BTP state, by clearing all sessions and buffers, and resetting the timeouts to their default values.
    pub fn reset(&self) {
        self.inner.lock(|inner| {
            inner.reset();

            self.recv_notif.notify();
            self.send_notif.notify();
            self.outg_notif.notify();
        });
    }

    /// Whether a BTP handshake has established a session with this peer.
    pub fn is_session_established(&self, addr: BtAddr) -> bool {
        self.inner
            .lock(|inner| inner.session.is_established() && inner.session.address() == addr)
    }

    /// Set the strict MTU negotiation mode, which changes the behavior of the MTU negotiation in the handshake phase
    /// when there is a mismatch between the GATT MTU and the peer-reported MTU.
    ///
    /// By default, the session uses the smaller of the two, as the Matter spec asks. In the strict mode, it uses
    /// the minimum MTU instead.
    pub fn set_strict_mtu_nego(&self, strict_mtu_nego: bool) {
        self.inner
            .lock(|inner| inner.set_strict_mtu_nego(strict_mtu_nego));
    }

    /// Set the BTP role.
    ///
    /// - `false` (the default) - the GATT Peripheral role, i.e. rs-matter is the Accessory/Device.
    ///   The peer (Commissioner) initiates the BTP handshake by writing a Handshake Request on `C1`;
    ///   we respond with a Handshake Response indicated on `C2`.
    /// - `true` - the GATT Central role, i.e. rs-matter is the Controller/Commissioner.
    ///   We initiate the BTP handshake ourselves by writing a Handshake Request on the peer's `C1`
    ///   characteristic (surfaced via `process_outgoing`), and the peer responds with a Handshake
    ///   Response, which we consume via `process_incoming` on the peer's `C2` indications.
    ///
    /// This must be called (with `true`) *before* the first `process_outgoing`/`process_incoming`
    /// when acting as a Central, so that the pending initial handshake is emitted.
    ///
    /// See the [`Btp`] type documentation for the full Peripheral vs Central contract.
    pub fn set_initiator(&self, initiator: bool) {
        self.inner.lock(|inner| {
            inner.session.set_initiator(initiator);

            // A freshly-flagged initiator has a handshake pending to emit.
            self.outg_notif.notify();
        });
    }

    /// Set the BTP timeouts, by configuring the ACK timeout and the connection idle timeout.
    ///
    /// Only used by the unit tests.
    #[allow(dead_code)]
    pub(crate) fn set_timeouts(&self, ack_timeout_secs: u8, conn_idle_timeout_secs: u8) {
        self.inner.lock(|inner| {
            inner.set_timeouts(ack_timeout_secs, conn_idle_timeout_secs);

            self.recv_notif.notify();
            self.send_notif.notify();
            self.outg_notif.notify();
        });
    }

    /// Check if the session has timed out due to inactivity (connection timeout).
    pub fn timeout(&self) -> bool {
        self.inner.lock(|inner| inner.timeout())
    }

    /// Wait until the session has timed out due to inactivity (connection timeout).
    pub async fn wait_timeout(&self) {
        // Check every 2 seconds
        // The connection timeout should be at least 1 second, but in production
        // use cases is anyway hard-coded to `BTP_CONN_IDLE_TIMEOUT_SECS`
        //
        // And even for testing, timeouting an extra second late is not a prob
        const TIMEOUT_CHECK_SECS: u64 = 2;

        while !self.timeout() {
            Timer::after_secs(TIMEOUT_CHECK_SECS).await;
        }
    }

    /// Process an incoming BLE packet
    ///
    /// This method is expected to be called by the OS-specific GATT Peripheral or Central when a packet is received from the peer.
    ///
    /// # Arguments
    /// - `gatt_mtu`: the GATT MTU (if known) to be used for processing the incoming packet.
    ///   This is needed in order to properly process the BTP handshake packets, which contain the peer's supported MTU.
    ///   If `None` is provided, the processing will assume that the GATT MTU is unknown, and will use the minimum MTU for processing the handshake packets.
    /// - `addr`: the address of the peer from where the packet originates
    /// - `data`: the incoming packet data, which is expected to be the payload of a GATT Write request (when we are the Peripheral) or a GATT indication (when we are the Central)
    ///
    /// # Returns
    /// - As the Peripheral, always `Ok`: a packet that breaks the protocol closes the session with the peer instead.
    /// - As the Central, `Err` for such a packet.
    pub fn process_incoming(
        &self,
        gatt_mtu: Option<u16>,
        addr: BtAddr,
        data: &[u8],
    ) -> Result<(), NetworkError> {
        self.inner.lock(|inner| {
            inner.process_incoming(gatt_mtu, addr, data)?;

            self.recv_notif.notify();
            // A closed or new session drops an SDU left unsent, so a sender may proceed.
            self.send_notif.notify();
            self.outg_notif.notify();

            Ok(())
        })
    }

    /// Process outgoing data and prepare it to be sent to the peer.
    ///
    /// This method is expected to be called by the OS-specific GATT Peripheral or Central periodically and when `Btp::wait_outgoing` is notified,
    /// in order to check if there is any data to send to the peer.
    ///
    /// The data to be sent is expected to be sent by the OS-specific GATT Peripheral or Central via a GATT indication (when we are the Peripheral)
    /// or a GATT Write request (when we are the Central).
    ///
    /// # Arguments
    /// - `gatt_mtu`: the GATT MTU (if known) to be used for processing the outgoing packet.
    ///   This is needed in order to properly process the BTP handshake packets, which require to know the MTU in order to properly segment the outgoing data.
    ///   If `None` is provided, the processing will assume that the GATT MTU is unknown, and will use the minimum MTU for processing the handshake packets.
    /// - `buf`: the buffer to be used for preparing the outgoing packet data, which is expected to be the payload of a GATT indication (when we are the Peripheral)
    ///   or a GATT Write request (when we are the Central). A size of 512 (max MTU) should be enough.
    ///
    /// # Returns
    /// - `Ok(len)` if there is data to be sent to the peer, where `len` is the size of the prepared packet data to be sent.
    ///   The prepared packet data will be written to the provided `buf` buffer.
    /// - `Ok(0)` if there is no data to be sent to the peer at the moment.
    /// - `Err` if there was an error during processing the outgoing data.
    pub fn process_outgoing(
        &self,
        gatt_mtu: Option<u16>,
        buf: &mut [u8],
    ) -> Result<usize, NetworkError> {
        self.inner.lock(|inner| {
            let len = inner.process_outgoing(gatt_mtu, buf)?;

            if inner.outgoing_sdu.buf.is_empty() {
                self.send_notif.notify();
            }

            Ok(len)
        })
    }

    /// Wait until there is at least one packet to be sent to the peer,
    /// by waiting for a notification that is triggered when there is new outgoing data to be sent.
    pub async fn wait_outgoing(&self) {
        // Check every second
        // The ack timeout should be at least 1 second, but in production
        // use cases is anyway hard-coded to `BTP_ACK_SEND_TIMEOUT_SECS`
        const ACK_TIMEOUT_CHECK_SECS: u64 = 1;

        select(
            self.outg_notif.wait(),
            Timer::after_secs(ACK_TIMEOUT_CHECK_SECS),
        )
        .await;
    }

    /// Wait until there is at least one Matter (a.k.a. BTP SDU) packet available for consumption.
    pub async fn wait_available(&self) -> Result<(), NetworkError> {
        loop {
            let available = self.inner.lock(|inner| inner.available());

            if available {
                break;
            }

            self.recv_notif.wait().await;
        }

        Ok(())
    }

    /// Receive a Matter (a.k.a. BTP SDU) packet.
    ///
    /// If there is no packet available, this method will block asynchronously until a packet is available.
    /// Returns the size of the received packet, as well as the address of the BLE peer from where the packet originates.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<(usize, BtAddr), NetworkError> {
        loop {
            let result = self.inner.lock(|inner| {
                let result = inner.recv(buf)?;

                if result.is_some() {
                    self.outg_notif.notify();
                }

                Ok::<_, NetworkError>(result)
            })?;

            if let Some(result) = result {
                break Ok(result);
            }

            self.recv_notif.wait().await;
        }
    }

    /// Send a Matter (a.k.a. BTP SDU) packet to the specified BLE peer.
    ///
    /// Fails if the packet buffered before it is not taken within the connection idle
    /// timeout: no GATT Peripheral or Central serves a session then. That packet is
    /// dropped, so that the sends after this one do not wait for it too.
    pub fn send<'a>(
        &'a self,
        data: &'a [u8],
        addr: BtAddr,
    ) -> impl Future<Output = Result<(), NetworkError>> + 'a {
        self.send_to_addr(data, Some(addr))
    }

    /// As [`Btp::send`], failing with `NoNetworkInterface` when there is no peer address.
    async fn send_to_addr(&self, data: &[u8], addr: Option<BtAddr>) -> Result<(), NetworkError> {
        let addr = addr.ok_or(NetworkErrorCode::NoNetworkInterface)?;

        let timeout_secs = self.inner.lock(|inner| inner.conn_idle_timeout_secs);
        let mut timeout = pin!(Timer::after_secs(timeout_secs as u64));

        loop {
            let sent = self.inner.lock(|inner| {
                let sent = inner.send(data, addr)?;

                if sent {
                    self.outg_notif.notify();
                }

                Ok::<_, NetworkError>(sent)
            })?;

            if sent {
                break Ok(());
            }

            if let Either::Second(()) = select(self.send_notif.wait(), &mut timeout).await {
                warn!(
                    "BTP: the packet before was not taken in {}s, dropping it",
                    timeout_secs
                );

                self.inner.lock(|inner| inner.outgoing_sdu.reset());

                break Err(NetworkErrorCode::ResourceExhausted.into());
            }
        }
    }
}

impl Default for Btp {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkSend for &Btp {
    fn send_to(
        &mut self,
        data: &[u8],
        addr: Address,
    ) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).send_to_addr(data, addr.btp())
    }
}

impl NetworkReceive for &Btp {
    fn wait_available(&mut self) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).wait_available()
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        (*self)
            .recv(buffer)
            .await
            .map(|(len, addr)| (len, Address::Btp(addr)))
    }
}

impl NetworkSend for Btp {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), NetworkError> {
        (&*self).send_to(data, addr).await
    }
}

impl NetworkReceive for Btp {
    fn wait_available(&mut self) -> impl Future<Output = Result<(), NetworkError>> {
        (*self).wait_available()
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        (&*self).recv_from(buffer).await
    }
}

/// The inner state of the BTP protocol, containing the session state, the outgoing SDU buffer, and the timeouts configuration.
struct BtpInner {
    session: Session,
    outgoing_sdu: OutgoingSdu,
    ack_timeout_secs: u8,
    conn_idle_timeout_secs: u8,
}

impl BtpInner {
    /// Construct a new BtpInner instance with default values.
    const fn new() -> Self {
        Self {
            session: Session::new(),
            outgoing_sdu: OutgoingSdu::new(),
            ack_timeout_secs: BTP_ACK_SEND_TIMEOUT_SECS,
            conn_idle_timeout_secs: BTP_CONN_IDLE_TIMEOUT_SECS,
        }
    }

    /// Create an in-place initializer for a BtpInner instance.
    fn init() -> impl Init<Self> {
        init!(Self {
            session <- Session::init(),
            outgoing_sdu <- OutgoingSdu::init(),
            ack_timeout_secs: BTP_ACK_SEND_TIMEOUT_SECS,
            conn_idle_timeout_secs: BTP_CONN_IDLE_TIMEOUT_SECS,
        })
    }

    /// Reset the BtpInner state, by resetting the session, clearing the outgoing SDU buffer, and resetting the timeouts to their default values.
    fn reset(&mut self) {
        self.session.reset();
        self.outgoing_sdu.reset();
        self.ack_timeout_secs = BTP_ACK_SEND_TIMEOUT_SECS;
        self.conn_idle_timeout_secs = BTP_CONN_IDLE_TIMEOUT_SECS;
    }

    /// Set the strict MTU negotiation mode, which changes the behavior of the MTU negotiation in the handshake phase
    /// when there is a mismatch between the GATT MTU and the peer-reported MTU.
    fn set_strict_mtu_nego(&mut self, strict_mtu_nego: bool) {
        self.session.set_strict_mtu_nego(strict_mtu_nego);
    }

    /// Set the BTP timeouts, by configuring the ACK timeout and the connection idle timeout.
    /// Only used by the unit tests.
    fn set_timeouts(&mut self, ack_timeout_secs: u8, conn_idle_timeout_secs: u8) {
        self.ack_timeout_secs = ack_timeout_secs;
        self.conn_idle_timeout_secs = conn_idle_timeout_secs;
    }

    /// Process an incoming BLE packet
    fn process_incoming(
        &mut self,
        gatt_mtu: Option<u16>,
        addr: BtAddr,
        data: &[u8],
    ) -> Result<(), NetworkError> {
        if self.session.is_initiator() {
            return self.session.process_rx(gatt_mtu, addr, data);
        }

        // As the peripheral, a bad segment closes the session, rather than
        // fail the GATT peripheral and with it the device: the client then
        // times out, or starts a new session.
        if let Err(err) = self.session.process_rx(gatt_mtu, addr, data) {
            warn!(
                "BTP: closing the session with {} after a bad segment, error code {:?}",
                addr,
                err.code()
            );

            self.session.reset();
            self.outgoing_sdu.reset();
        } else if self.session.is_handshake_due() {
            // A new session: what an earlier one left unsent is not for it
            self.outgoing_sdu.reset();
        }

        Ok(())
    }

    /// Process outgoing data and prepare it to be sent to the peer.
    fn process_outgoing(
        &mut self,
        gatt_mtu: Option<u16>,
        buf: &mut [u8],
    ) -> Result<usize, NetworkError> {
        let len = self.session.prep_tx_handshake(gatt_mtu, buf)?;
        if len > 0 {
            return Ok(len);
        }

        if !self.outgoing_sdu.buf.is_empty() {
            if self.outgoing_sdu.address == self.session.address() {
                let len = self.session.prep_tx_data(
                    &self.outgoing_sdu.buf,
                    &mut self.outgoing_sdu.buf_offset,
                    buf,
                )?;
                if len > 0 {
                    if self.outgoing_sdu.buf_offset == self.outgoing_sdu.buf.len() {
                        self.outgoing_sdu.reset();
                    }

                    return Ok(len);
                }
            } else if self.session.is_established() {
                // The queued SDU is addressed to a *different* peer than the
                // current session - it is stale, drop it.
                //
                // We must only do this once the session is established. As an
                // initiator (GATT Central), an SDU (e.g. the PASE
                // PBKDFParamRequest) can be queued *before* the BTP handshake
                // completes, i.e. while the session address is still unset
                // (all-zero). Dropping it then would silently lose the first
                // Matter message and stall commissioning; instead we keep it
                // queued until the handshake response establishes the session,
                // and send it afterwards.
                self.outgoing_sdu.reset();
            }
        }

        if self
            .session
            .is_ack_due(Instant::now(), self.ack_timeout_secs as _)
        {
            // Nothing is sent when the peer's window is full
            return self.session.prep_tx_data(&[], &mut 0, buf);
        }

        Ok(0)
    }

    /// Check if there is at least one Matter (a.k.a. BTP SDU) packet available for consumption.
    fn available(&self) -> bool {
        self.session.message_available()
    }

    /// Receive a Matter (a.k.a. BTP SDU) packet.
    ///
    /// Returns the size of the received packet, as well as the address of the BLE peer from where the packet originates,
    /// or 0 if there is no packet available for reception.
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, BtAddr)>, NetworkError> {
        if self.session.message_available() {
            let len = self.session.fetch_message(buf)?;

            Ok(Some((len, self.session.address())))
        } else {
            Ok(None)
        }
    }

    /// Send a Matter (a.k.a. BTP SDU) packet to the specified BLE peer.
    ///
    /// Returns `Ok(true)` if the packet was successfully buffered for sending,
    /// `Ok(false)` if there is already an outgoing packet being buffered (i.e. the caller should retry later),
    /// or an error if there was an error during buffering the packet for sending.
    fn send(&mut self, data: &[u8], addr: BtAddr) -> Result<bool, NetworkError> {
        if data.is_empty() || data.len() > MAX_TX_PACKET_SIZE {
            Err(NetworkErrorCode::BufferTooSmall.into())
        } else if self.outgoing_sdu.buf.is_empty() {
            self.outgoing_sdu.address = addr;
            self.outgoing_sdu.buf_offset = 0;
            unwrap!(self.outgoing_sdu.buf.extend_from_slice(data));

            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Check if the session has timed out due to inactivity (connection timeout).
    fn timeout(&self) -> bool {
        self.session
            .is_timed_out(Instant::now(), self.conn_idle_timeout_secs as _)
    }
}

/// The state of an outgoing BTP SDU, containing the peer address, the SDU data buffer, and the current offset in the buffer for sending.
struct OutgoingSdu {
    address: BtAddr,
    buf: Vec<u8, MAX_TX_PACKET_SIZE>,
    buf_offset: usize,
}

impl OutgoingSdu {
    const fn new() -> Self {
        Self {
            address: BtAddr([0; 6]),
            buf: Vec::new(),
            buf_offset: 0,
        }
    }

    fn init() -> impl Init<Self> {
        init!(Self {
            address: BtAddr([0; 6]),
            buf <- crate::utils::storage::Vec::init(),
            buf_offset: 0,
        })
    }

    fn reset(&mut self) {
        self.address = BtAddr([0; 6]);
        self.buf.clear();
        self.buf_offset = 0;
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod test {
    use super::*;
    use crate::utils::futures::block_on;

    const PEER_ADDR: BtAddr = BtAddr([1, 2, 3, 4, 5, 6]);

    fn incoming(btp: &Btp, data: &[u8]) {
        incoming_mtu(btp, None, data)
    }

    fn expect_outgoing(btp: &Btp, data: &[u8]) {
        expect_outgoing_mtu(btp, None, data)
    }

    /// Generate `GattPeripheralEvent::Write` event for the peer
    fn incoming_mtu(btp: &Btp, gatt_mtu: Option<u16>, data: &[u8]) {
        btp.process_incoming(gatt_mtu, PEER_ADDR, data).unwrap();
    }

    /// Expect to receive the provided data from the peer as if the BTP protocol
    /// did call `indicate`
    fn expect_outgoing_mtu(btp: &Btp, gatt_mtu: Option<u16>, data: &[u8]) {
        let mut buf = [0; 512];

        let len = btp.process_outgoing(gatt_mtu, &mut buf).unwrap();

        assert_eq!(&buf[..len], data);
    }

    fn send(btp: &Btp, data: &[u8]) {
        block_on(btp.send(data, PEER_ADDR)).unwrap();
    }

    fn expect_recv(btp: &Btp, data: &[u8]) {
        let mut buf = [0; 2048];

        let (len, addr) = block_on(btp.recv(&mut buf)).unwrap();

        assert_eq!(addr, PEER_ADDR);
        assert_eq!(&buf[..len], data);
    }

    /// A send waits for the packet before it to be taken for at most the connection
    /// idle timeout; then that packet is dropped, and the next send goes through.
    #[test]
    fn test_send_without_a_session_times_out() {
        let btp = Btp::new();
        btp.set_timeouts(1, 1);

        send(&btp, &[1, 2, 3]);

        let err = block_on(btp.send(&[4, 5, 6], PEER_ADDR)).unwrap_err();
        assert!(matches!(err.code(), NetworkErrorCode::ResourceExhausted));

        send(&btp, &[7, 8, 9]);
    }

    #[test]
    fn test_mtu_timeout() {
        #[cfg(all(feature = "std", not(target_os = "espidf")))]
        {
            // No timestamps: the logger stays installed for every later test
            // in this process, and Miri has no wall clock under isolation
            let _ = env_logger::Builder::from_env(
                env_logger::Env::default().filter_or(env_logger::DEFAULT_FILTER_ENV, "info"),
            )
            .format_timestamp(None)
            .try_init();
        }

        let btp = Btp::new();
        btp.set_timeouts(1, 2);

        incoming_mtu(
            &btp,
            Some(0xc8),
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x05],
        );

        // Expected MTU in response is 0xc8 - 3 = 0xc5
        expect_outgoing(&btp, &[0x65, 0x6c, 0x04, 0xc5, 0x00, 0x05]);

        block_on(Timer::after_secs(3));

        assert!(btp.timeout());

        /////////////////////////////////

        btp.reset();

        // GATT MTU is unknown
        incoming_mtu(
            &btp,
            None,
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x05],
        );

        // Expected MTU is the minimum one (0x14)
        expect_outgoing(&btp, &[0x65, 0x6c, 0x04, 0x14, 0x00, 0x05]);
    }

    /// When the peer reports another MTU than our GATT MTU, the session takes the smaller
    /// of the two, never below the minimum; the strict mode takes the minimum.
    #[test]
    fn test_mtu_mismatch() {
        // GATT MTU 0x100, peer 0xf7: 0xf7 - 3 = 0xf4
        let btp = Btp::new();
        incoming_mtu(
            &btp,
            Some(0x100),
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0xf7, 0x00, 0x05],
        );
        expect_outgoing(&btp, &[0x65, 0x6c, 0x04, 0xf4, 0x00, 0x05]);

        // GATT MTU 0xc8, peer 0x100: 0xc8 - 3 = 0xc5
        let btp = Btp::new();
        incoming_mtu(
            &btp,
            Some(0xc8),
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0x00, 0x01, 0x05],
        );
        expect_outgoing(&btp, &[0x65, 0x6c, 0x04, 0xc5, 0x00, 0x05]);

        // Peer below the minimum: the minimum (0x14)
        let btp = Btp::new();
        incoming_mtu(
            &btp,
            Some(0x100),
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0x02, 0x00, 0x05],
        );
        expect_outgoing(&btp, &[0x65, 0x6c, 0x04, 0x14, 0x00, 0x05]);

        // Strict mode: the minimum (0x14)
        let btp = Btp::new();
        btp.set_strict_mtu_nego(true);
        incoming_mtu(
            &btp,
            Some(0x100),
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0xf7, 0x00, 0x05],
        );
        expect_outgoing(&btp, &[0x65, 0x6c, 0x04, 0x14, 0x00, 0x05]);
    }

    /// The session uses version 4, wherever it is in the list of the peer; without it, there is
    /// no session.
    #[test]
    fn test_version_nego() {
        for versions in [
            [0x04, 0, 0, 0],
            [0x54, 0, 0, 0],
            [0x45, 0, 0, 0],
            [0x43, 0, 0, 0],
            [0x65, 0x04, 0, 0],
            [0xba, 0x98, 0x76, 0x45],
        ] {
            let btp = Btp::new();
            let [v0, v1, v2, v3] = versions;
            incoming(&btp, &[0x65, 0x6c, v0, v1, v2, v3, 0xc8, 0x00, 0x05]);
            expect_outgoing(&btp, &[0x65, 0x6c, 0x04, 0x14, 0x00, 0x05]);
        }

        for versions in [
            [0, 0, 0, 0],
            [0x05, 0, 0, 0],
            [0x53, 0, 0, 0],
            [0x40, 0, 0, 0],
        ] {
            let btp = Btp::new();
            let [v0, v1, v2, v3] = versions;
            incoming(&btp, &[0x65, 0x6c, v0, v1, v2, v3, 0xc8, 0x00, 0x05]);
            expect_outgoing(&btp, &[]);
            assert!(!btp.is_session_established(PEER_ADDR));
        }
    }

    // Utility to do the negotiation phase with a minumum MTU
    fn nego_min_mtu() -> Btp {
        let btp = Btp::new();

        incoming(
            &btp,
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x05],
        );

        // Peer window = 1 because of this handshake resp
        expect_outgoing(&btp, &[0x65, 0x6c, 0x04, 0x14, 0x00, 0x05]);

        btp
    }

    #[test]
    fn test_short_read() {
        let btp = nego_min_mtu();

        send(&btp, &[0, 1, 2, 3]);

        expect_outgoing(&btp, &[5, 1, 4, 0, 0, 1, 2, 3]);
    }

    /// A Handshake Request with a window size of 0 is rejected, as the peer could
    /// not even receive the Handshake Response.
    #[test]
    fn test_handshake_window_size_0() {
        let btp = Btp::new();

        incoming(
            &btp,
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x00],
        );

        assert!(!btp.is_session_established(PEER_ADDR));
        expect_outgoing(&btp, &[]);
    }

    /// A peer that sends more packets than our receive window allows breaks the
    /// protocol, so the session is closed.
    #[test]
    fn test_recv_window_overflow() {
        let btp = nego_min_mtu();

        // A window of 5 packets, and no ACKs in between
        for seq in 0..5 {
            incoming(&btp, &[5, seq, 1, 0, seq]);
            assert!(btp.is_session_established(PEER_ADDR));
        }

        incoming(&btp, &[5, 5, 1, 0, 5]);
        assert!(!btp.is_session_established(PEER_ADDR));
    }

    /// An ACK for a packet that was not sent breaks the protocol, so the session is closed.
    #[test]
    fn test_ack_for_unsent_packet() {
        let btp = nego_min_mtu();

        incoming(&btp, &[0x0d, 3, 0, 1, 0, 1]);
        assert!(!btp.is_session_established(PEER_ADDR));
    }

    /// When an ACK is due but the peer's window is full, nothing is sent.
    #[test]
    fn test_ack_due_with_full_peer_window() {
        let btp = nego_min_mtu();
        let mut buf = [0; 512];

        // A long message of ours, sent until the peer's window is full
        send(&btp, &[0; 200]);
        while btp.process_outgoing(None, &mut buf).unwrap() > 0 {}

        // The peer sends segments of a long message of its own and never ACKs ours,
        // until an ACK is due
        incoming(&btp, &[&[0x01, 0, 0xe8, 0x03][..], &[0; 16]].concat());
        for seq in 1..6 {
            incoming(&btp, &[&[0x02, seq][..], &[0; 18]].concat());
            while btp.process_outgoing(None, &mut buf).unwrap() > 0 {}
        }

        assert!(btp.is_session_established(PEER_ADDR));
    }

    /// A peer offers a window of 1, then sends a segment that does not acknowledge our
    /// Handshake Response. An ACK is due, but the peer's window is full, so nothing is sent.
    #[test]
    fn test_ack_due_with_window_1() {
        let btp = Btp::new();
        let gatt_mtu = Some(247);

        incoming_mtu(
            &btp,
            gatt_mtu,
            &[0x65, 0x6c, 0x54, 0x00, 0x00, 0x00, 0xf7, 0x00, 0x01],
        );
        expect_outgoing_mtu(&btp, gatt_mtu, &[0x65, 0x6c, 0x04, 0xf4, 0x00, 0x01]);

        // The first segment of a long message, without an ACK
        incoming_mtu(
            &btp,
            gatt_mtu,
            &[&[0x01, 0x00, 0xe2, 0x01][..], &[0; 240]].concat(),
        );

        expect_outgoing_mtu(&btp, gatt_mtu, &[]);
        assert!(btp.is_session_established(PEER_ADDR));
    }

    #[test]
    fn test_short_write() {
        let btp = nego_min_mtu();

        incoming(&btp, &[5, 0, 3, 0, 1, 2, 3]);

        expect_recv(&btp, &[1, 2, 3]);
    }

    #[test]
    fn test_long_read() {
        let btp = nego_min_mtu();

        send(&btp, &[0; 52]);

        // Long msg beginning
        expect_outgoing(
            &btp,
            &[1, 1, 52, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );

        // Long msg continue
        expect_outgoing(
            &btp,
            &[2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );

        // Long msg end
        expect_outgoing(
            &btp,
            &[6, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
    }

    #[test]
    fn test_long_write() {
        let btp = nego_min_mtu();

        // Beginning
        incoming(
            &btp,
            &[
                1, 0, 30, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            ],
        );

        // End
        incoming(
            &btp,
            &[4, 1, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30],
        );

        expect_recv(
            &btp,
            &[
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                24, 25, 26, 27, 28, 29, 30,
            ],
        );
    }

    #[test]
    fn test_long_read_ack() {
        let btp = nego_min_mtu();

        // A short message, to pump up the ack window
        send(&btp, &[0, 1, 2, 3]);

        // Peer window = 2
        expect_outgoing(&btp, &[5, 1, 4, 0, 0, 1, 2, 3]);

        send(&btp, &[0; 100]);

        // Long msg beginning
        // Peer window = 3
        expect_outgoing(
            &btp,
            &[1, 2, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );

        // Long msg continue
        // Peer window = 4
        expect_outgoing(
            &btp,
            &[2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );

        // Send ACK from the peer as its window is full by now (5 - 1) = 4
        incoming(&btp, &[8, 3, 0]);

        // Long msg end + ACK
        // Peer window = 0, final packet
        expect_outgoing(
            &btp,
            &[10, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
    }

    #[test]
    fn test_long_write_ack() {
        let btp = nego_min_mtu();

        // Beginning
        incoming(
            &btp,
            &[1, 0, 44, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );

        // Continue
        incoming(
            &btp,
            &[2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );

        // End
        incoming(&btp, &[4, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        expect_recv(&btp, &[0; 44]);
    }

    #[test]
    fn test_idle_ping_pong() {
        let btp = nego_min_mtu();

        btp.set_timeouts(1, 10);

        // The peripheral should send the first ACK for the handshake response
        incoming(&btp, &[8, 0, 0]);

        block_on(Timer::after_secs(1));

        // BTP should - in X seconds - ACK our message so that the session does not timeout
        expect_outgoing(&btp, &[8, 0, 1]);

        // The peripheral should ACK it
        incoming(&btp, &[8, 1, 1]);

        block_on(Timer::after_secs(1));

        // BTP should - in X seconds - ACK again
        expect_outgoing(&btp, &[8, 1, 2]);
    }

    /// Pump any pending outgoing frame from `from` into `to`. Returns whether a
    /// frame was moved.
    fn pump(from: &Btp, from_addr: BtAddr, to: &Btp, gatt_mtu: Option<u16>) -> bool {
        let mut buf = [0u8; 512];
        let len = from.process_outgoing(gatt_mtu, &mut buf).unwrap();
        if len == 0 {
            return false;
        }
        to.process_incoming(gatt_mtu, from_addr, &buf[..len])
            .unwrap();
        true
    }

    /// As the initiator, a Handshake Response with an MTU below the minimum is rejected.
    #[test]
    fn test_initiator_handshake_mtu_too_small() {
        const RESPONDER_ADDR: BtAddr = BtAddr([0xbb; 6]);

        let initiator = Btp::new();
        initiator.set_initiator(true);

        send_to(&initiator, RESPONDER_ADDR, &[1, 2, 3]);

        let mut buf = [0u8; 512];
        assert!(initiator.process_outgoing(None, &mut buf).unwrap() > 0);

        // Version 4, MTU 0, window size 5
        assert!(initiator
            .process_incoming(None, RESPONDER_ADDR, &[0x65, 0x6c, 0x04, 0x00, 0x00, 0x05])
            .is_err());
        assert!(!initiator.is_session_established(RESPONDER_ADDR));
    }

    /// As the initiator, a second Handshake Response is rejected.
    #[test]
    fn test_initiator_second_handshake_resp() {
        const RESPONDER_ADDR: BtAddr = BtAddr([0xbb; 6]);
        const RESP: &[u8] = &[0x65, 0x6c, 0x04, 0x14, 0x00, 0x05];

        let initiator = Btp::new();
        initiator.set_initiator(true);

        send_to(&initiator, RESPONDER_ADDR, &[1, 2, 3]);

        let mut buf = [0u8; 512];
        assert!(initiator.process_outgoing(None, &mut buf).unwrap() > 0);

        initiator
            .process_incoming(None, RESPONDER_ADDR, RESP)
            .unwrap();
        assert!(initiator.is_session_established(RESPONDER_ADDR));

        assert!(initiator
            .process_incoming(None, RESPONDER_ADDR, RESP)
            .is_err());
    }

    /// End-to-end BTP handshake + first data packet between an **initiator**
    /// (GATT Central) and a **responder** (GATT Peripheral), both in-process.
    ///
    /// This is the regression test for the controller-side (initiator) BTP path:
    /// the initiator queues a Matter SDU *before* the handshake has completed
    /// (exactly as a commissioner does when it sends the PASE PBKDFParamRequest),
    /// and that SDU must survive the handshake and be delivered to the responder.
    #[test]
    fn test_initiator_handshake_then_data() {
        const INITIATOR_ADDR: BtAddr = BtAddr([0xaa; 6]);
        const RESPONDER_ADDR: BtAddr = BtAddr([0xbb; 6]);

        let gatt_mtu = Some(0xc8);

        let initiator = Btp::new();
        initiator.set_initiator(true);

        let responder = Btp::new();

        // The commissioner queues its first Matter message (a PASE
        // PBKDFParamRequest, here stubbed) *before* the BTP handshake completes.
        let sdu: &[u8] = &[1, 2, 3, 4, 5];
        send_to(&initiator, RESPONDER_ADDR, sdu);

        // Handshake: initiator -> request -> responder.
        assert!(pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu));
        // Responder -> response -> initiator.
        assert!(pump(&responder, RESPONDER_ADDR, &initiator, gatt_mtu));

        // Now the initiator's queued SDU must flow to the responder. Pump every
        // frame the initiator has to send (data segments + acks) into the
        // responder until the responder can deliver the full SDU.
        for _ in 0..8 {
            if !pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu) {
                break;
            }
        }

        let mut buf = [0u8; 512];
        let (len, addr) = block_on(responder.recv(&mut buf)).unwrap();
        assert_eq!(addr, INITIATOR_ADDR);
        assert_eq!(&buf[..len], sdu);

        // Now the reverse direction: the responder replies with its own SDU (as a
        // device would with the PASE PBKDFParamResponse). This exercises the
        // initiator's receive-sequence handling - the responder's Handshake
        // Response was its seq 0, so its first data segment is seq 1, and the
        // initiator must accept it rather than rejecting it as out-of-sequence.
        let reply: &[u8] = &[9, 8, 7, 6];
        send_to(&responder, INITIATOR_ADDR, reply);

        for _ in 0..8 {
            if !pump(&responder, RESPONDER_ADDR, &initiator, gatt_mtu) {
                break;
            }
        }

        let (len, addr) = block_on(initiator.recv(&mut buf)).unwrap();
        assert_eq!(addr, RESPONDER_ADDR);
        assert_eq!(&buf[..len], reply);
    }

    /// An initiator skips a data segment that comes before the handshake
    /// response, as a GATT stack may hand it one left over from an earlier
    /// connection (BlueZ hands a new subscriber the characteristic's current
    /// value), and the handshake then goes on as usual.
    #[test]
    fn test_initiator_skips_a_data_segment_before_the_handshake_response() {
        const INITIATOR_ADDR: BtAddr = BtAddr([0xaa; 6]);
        const RESPONDER_ADDR: BtAddr = BtAddr([0xbb; 6]);

        let gatt_mtu = Some(0xc8);

        let initiator = Btp::new();
        initiator.set_initiator(true);

        let responder = Btp::new();

        let sdu: &[u8] = &[1, 2, 3, 4, 5];
        send_to(&initiator, RESPONDER_ADDR, sdu);

        assert!(pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu));

        // A whole SDU in one segment (Beginning and End), acking 0, sequence 5,
        // as the last segment of an earlier connection might be.
        initiator
            .process_incoming(gatt_mtu, RESPONDER_ADDR, &[0x0d, 0, 5, 3, 0, 9, 9, 9])
            .unwrap();
        assert!(!initiator.is_session_established(RESPONDER_ADDR));

        assert!(pump(&responder, RESPONDER_ADDR, &initiator, gatt_mtu));
        assert!(initiator.is_session_established(RESPONDER_ADDR));

        for _ in 0..8 {
            if !pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu) {
                break;
            }
        }

        let mut buf = [0u8; 512];
        let (len, addr) = block_on(responder.recv(&mut buf)).unwrap();
        assert_eq!(addr, INITIATOR_ADDR);
        assert_eq!(&buf[..len], sdu);
    }

    /// A client can close its session by unsubscribing from `C2` and start a
    /// new one on the same connection. The responder then starts afresh on the
    /// new Handshake Request, rather than go on with the old sequence numbers.
    #[test]
    fn test_responder_starts_afresh_on_a_new_handshake() {
        const INITIATOR_ADDR: BtAddr = BtAddr([0xaa; 6]);
        const RESPONDER_ADDR: BtAddr = BtAddr([0xbb; 6]);

        let gatt_mtu = Some(0xc8);

        let responder = Btp::new();

        for (sdu, reply) in [(&[1u8, 2, 3][..], &[4u8, 5][..]), (&[6, 7, 8, 9], &[10])] {
            let initiator = Btp::new();
            initiator.set_initiator(true);

            send_to(&initiator, RESPONDER_ADDR, sdu);

            assert!(pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu));
            assert!(pump(&responder, RESPONDER_ADDR, &initiator, gatt_mtu));

            for _ in 0..8 {
                if !pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu) {
                    break;
                }
            }

            assert!(responder.inner.lock(|inner| inner.available()));

            let mut buf = [0u8; 512];
            let (len, addr) = block_on(responder.recv(&mut buf)).unwrap();
            assert_eq!(addr, INITIATOR_ADDR);
            assert_eq!(&buf[..len], sdu);

            send_to(&responder, INITIATOR_ADDR, reply);

            for _ in 0..8 {
                if !pump(&responder, RESPONDER_ADDR, &initiator, gatt_mtu) {
                    break;
                }
            }

            let (len, addr) = block_on(initiator.recv(&mut buf)).unwrap();
            assert_eq!(addr, RESPONDER_ADDR);
            assert_eq!(&buf[..len], reply);
        }
    }

    /// A bad segment closes the responder's session, rather than fail, and the
    /// client can then start a new one.
    #[test]
    fn test_responder_closes_the_session_on_a_bad_segment() {
        const INITIATOR_ADDR: BtAddr = BtAddr([0xaa; 6]);
        const RESPONDER_ADDR: BtAddr = BtAddr([0xbb; 6]);

        let gatt_mtu = Some(0xc8);

        let responder = Btp::new();

        let initiator = Btp::new();
        initiator.set_initiator(true);

        assert!(pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu));
        assert!(pump(&responder, RESPONDER_ADDR, &initiator, gatt_mtu));
        assert!(responder.is_session_established(INITIATOR_ADDR));

        // A whole SDU in one segment, with sequence 5 where 0 is due
        responder
            .process_incoming(gatt_mtu, INITIATOR_ADDR, &[0x0d, 0, 5, 3, 0, 9, 9, 9])
            .unwrap();
        assert!(!responder.is_session_established(INITIATOR_ADDR));

        let initiator = Btp::new();
        initiator.set_initiator(true);

        let sdu: &[u8] = &[1, 2, 3, 4, 5];
        send_to(&initiator, RESPONDER_ADDR, sdu);

        assert!(pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu));
        assert!(pump(&responder, RESPONDER_ADDR, &initiator, gatt_mtu));

        for _ in 0..8 {
            if !pump(&initiator, INITIATOR_ADDR, &responder, gatt_mtu) {
                break;
            }
        }

        let mut buf = [0u8; 512];
        let (len, addr) = block_on(responder.recv(&mut buf)).unwrap();
        assert_eq!(addr, INITIATOR_ADDR);
        assert_eq!(&buf[..len], sdu);
    }

    fn send_to(btp: &Btp, addr: BtAddr, data: &[u8]) {
        block_on(btp.send(data, addr)).unwrap();
    }

    /// An initiator must survive a peer/stack reporting a nonsensically small GATT
    /// MTU. BlueZ hands us whatever it has in `GattCharacteristic1.MTU`, and an MTU
    /// below the BTP header size once left the proposed window size dividing by
    /// zero - a panic on external input.
    #[test]
    fn test_initiator_handshake_tolerates_a_tiny_gatt_mtu() {
        for gatt_mtu in [Some(0), Some(1), Some(3), Some(20), Some(0xFFFF), None] {
            let btp = Btp::new();
            btp.set_initiator(true);

            let mut buf = [0u8; 512];
            let len = btp
                .process_outgoing(gatt_mtu, &mut buf)
                .unwrap_or_else(|e| panic!("gatt_mtu {gatt_mtu:?} failed: {e:?}"));

            // Whatever the peer claimed, we must emit a well-formed handshake
            // request proposing a usable (non-zero) window.
            assert!(len > 0, "gatt_mtu {gatt_mtu:?} produced no handshake");
        }
    }
}
