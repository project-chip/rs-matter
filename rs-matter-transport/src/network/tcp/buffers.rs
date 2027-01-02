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

//! Static TCP buffer pool and async slot/peer I/O loops.

use core::future::{pending, Future};
use core::net::SocketAddr;
use core::pin::pin;

use super::frame::{encode_frame_header, Frame, FRAME_HDR_LEN};
use super::slots::{
    is_encrypted_matter_frame, PeerSlot, PeerState, RxOutcome, SharedState, TxOutcome,
};
use super::{TcpConfig, TcpNetworkRead, TcpNetworkSocket, TcpNetworkSockets, TcpNetworkWrite};
use crate::network::Address;
use crate::network::{NetworkError, NetworkErrorCode};
use crate::plain_hdr::PlainHdr;
use crate::proto_hdr::ProtoHdr;
use crate::sc::{GeneralCode, OpCode, StatusReport, PROTO_ID_SECURE_CHANNEL};
use crate::utils::futures::{join, join_array, select, select3, yield_now, Either, Either3};
use crate::utils::init::{init, init_array_from_fn, Init};
use crate::utils::storage::WriteBuf;
use crate::utils::sync::blocking::{CellMutex, Mutex};
use crate::utils::sync::{IfMultiMutexGuard, MultiNotification};
use crate::utils::timers::{with_timeout, Duration, Instant, Timer};

/// Caller-owned static buffers and slot state for [`super::TcpNetwork`].
///
/// Initialize in static storage via [`Self::new`] or [`Self::init`]
/// so large frame arrays live outside async task futures.
pub struct TcpNetworkBuffers<
    const N: usize = { crate::MAX_RX_BUF_SIZE },
    const SLOTS: usize = 4,
    const TX_BUF: usize = { crate::MAX_RX_BUF_SIZE + FRAME_HDR_LEN },
> {
    bound: CellMutex<bool>,
    state: Mutex<SharedState<SLOTS>>,
    slots: [PeerSlot<N, TX_BUF>; SLOTS],
    rx_available: MultiNotification,
    slot_freed: MultiNotification,
}

enum PeerAction {
    Continue,
    Close { send_too_large: bool },
}

const fn validate_config<const N: usize, const SLOTS: usize, const TX_BUF: usize>() {
    core::assert!(N > 0, "TCP frame buffer size N must be non-zero");
    core::assert!(
        N <= crate::MAX_RX_BUF_SIZE,
        "TCP frame buffer size N must not exceed MAX_RX_BUF_SIZE"
    );
    core::assert!(SLOTS > 0, "TCP SLOTS must be non-zero");
    core::assert!(
        TX_BUF >= N + FRAME_HDR_LEN,
        "TCP TX_BUF must be at least N + FRAME_HDR_LEN"
    );
}

impl Default
    for TcpNetworkBuffers<{ crate::MAX_RX_BUF_SIZE }, 4, { crate::MAX_RX_BUF_SIZE + FRAME_HDR_LEN }>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const SLOTS: usize, const TX_BUF: usize> TcpNetworkBuffers<N, SLOTS, TX_BUF> {
    /// Create TCP network buffers.
    pub const fn new() -> Self {
        const {
            validate_config::<N, SLOTS, TX_BUF>();
        }
        Self {
            bound: CellMutex::new(false),
            state: Mutex::new(SharedState::new()),
            slots: [const { PeerSlot::new() }; SLOTS],
            rx_available: MultiNotification::new(),
            slot_freed: MultiNotification::new(),
        }
    }

    /// Create an in-place initializer for TCP network buffers.
    ///
    /// Prefer this over [`Self::new`] for large `N` or `SLOTS` to avoid
    /// materializing multi-KiB buffers on the stack.
    pub fn init() -> impl Init<Self> {
        const {
            validate_config::<N, SLOTS, TX_BUF>();
        }
        init!(Self {
            bound: CellMutex::new(false),
            state: Mutex::new(SharedState::new()),
            slots <- init_array_from_fn(|_| PeerSlot::init()),
            rx_available <- MultiNotification::init(),
            slot_freed <- MultiNotification::init(),
        })
    }

    pub(super) fn acquire(&self) -> bool {
        self.bound.lock(|bound| {
            if *bound {
                false
            } else {
                *bound = true;
                true
            }
        })
    }

    pub(super) fn release(&self) {
        self.bound.lock(|bound| *bound = false);
    }

    pub(super) fn reset_all(&self) {
        self.state.lock(|state| *state = SharedState::new());
        for slot in &self.slots {
            if let Ok(mut rx) = slot.rx.try_lock() {
                rx.reset();
            }
            slot.with_tx_mut(|tx| tx.reset());
        }
    }
}

impl<const N: usize, const SLOTS: usize, const TX_BUF: usize> TcpNetworkBuffers<N, SLOTS, TX_BUF> {
    /// Drive TCP accept/connect and all `SLOTS` concurrent peer I/O loops.
    pub(super) async fn run_with_listener<L>(
        &self,
        sockets: &L,
        slot_sockets: &[Mutex<Option<L::Socket>>; SLOTS],
        config: &TcpConfig,
    ) -> Result<(), NetworkError>
    where
        L: TcpNetworkSockets,
    {
        let listener_fut = self.run_listener(sockets, slot_sockets, config);
        let slots_fut = join_array(core::array::from_fn::<_, SLOTS, _>(|i| {
            self.run_slot(i, sockets, &slot_sockets[i], config)
        }));
        let (res, _) = join(listener_fut, slots_fut).await;
        res
    }

    async fn connect_pending_slot<L>(
        &self,
        sockets: &L,
        socket_cell: &Mutex<Option<L::Socket>>,
        slot_idx: usize,
        addr: SocketAddr,
        config: &TcpConfig,
    ) -> Option<L::Socket>
    where
        L: TcpNetworkSockets,
    {
        let connect_fut = with_timeout(config.connect_timeout, sockets.connect(addr));
        let wakeup_fut = self.slots[slot_idx].wakeup.wait();
        match select(pin!(connect_fut), pin!(wakeup_fut)).await {
            Either::First(Ok(Ok(mut socket))) => {
                let claimed = self.with_state_mut(|s| {
                    if s.slots[slot_idx].peer == PeerState::Connecting(addr) {
                        s.mark_connected(slot_idx, addr, false);
                        true
                    } else {
                        false
                    }
                });
                if claimed {
                    Some(socket)
                } else {
                    close_socket(&mut socket, config).await;
                    socket_cell.lock(|slot| slot.take())
                }
            }
            Either::First(Ok(Err(e))) => {
                warn!("TCP connect to {} failed: {:?}", addr, e);
                self.reset_if_connecting(slot_idx, addr).await;
                None
            }
            Either::First(Err(_)) => {
                warn!("TCP connect to {} timed out", addr);
                self.reset_if_connecting(slot_idx, addr).await;
                None
            }
            Either::Second(()) => socket_cell.lock(|slot| slot.take()),
        }
    }

    async fn reset_if_connecting(&self, slot_idx: usize, addr: SocketAddr) {
        if self.with_state(|s| s.slots[slot_idx].peer == PeerState::Connecting(addr)) {
            self.reset_slot(slot_idx, true).await;
        }
    }

    async fn run_listener<L>(
        &self,
        sockets: &L,
        slot_sockets: &[Mutex<Option<L::Socket>>; SLOTS],
        config: &TcpConfig,
    ) -> Result<(), NetworkError>
    where
        L: TcpNetworkSockets,
    {
        loop {
            match sockets.accept().await {
                Ok((addr, socket)) => {
                    self.assign_accepted_socket(slot_sockets, addr, socket, config)
                        .await;
                }
                Err(e) => {
                    warn!("TCP accept error: {:?}", e);
                    Timer::after(Duration::from_millis(10)).await;
                }
            }
        }
    }

    async fn assign_accepted_socket<S: TcpNetworkSocket>(
        &self,
        sockets: &[Mutex<Option<S>>; SLOTS],
        addr: SocketAddr,
        mut socket: S,
        config: &TcpConfig,
    ) {
        loop {
            let freed_wait = self.slot_freed.wait();
            enum AssignOutcome {
                Assigned(usize),
                WaitEviction(usize),
                Reject,
            }

            let outcome = self.with_state_mut(|s| {
                if let Some(idx) = s.find_connecting(addr) {
                    s.mark_connected(idx, addr, false);
                    return AssignOutcome::Assigned(idx);
                }
                if let Some(idx) = s.find_idle() {
                    s.mark_connected(idx, addr, true);
                    return AssignOutcome::Assigned(idx);
                }
                if let Some(evict_idx) = s.find_evictable() {
                    s.slots[evict_idx].close_requested = true;
                    return AssignOutcome::WaitEviction(evict_idx);
                }
                AssignOutcome::Reject
            });

            match outcome {
                AssignOutcome::Assigned(idx) => {
                    sockets[idx].lock(|slot| *slot = Some(socket));
                    self.slots[idx].wakeup.notify();
                    return;
                }
                AssignOutcome::WaitEviction(evict_idx) => {
                    self.slots[evict_idx].tx_changed.notify();
                    if with_timeout(config.send_timeout, freed_wait).await.is_err() {
                        close_socket(&mut socket, config).await;
                        return;
                    }
                }
                AssignOutcome::Reject => {
                    close_socket(&mut socket, config).await;
                    return;
                }
            }
        }
    }

    async fn run_slot<L: TcpNetworkSockets>(
        &self,
        slot_idx: usize,
        sockets: &L,
        socket_cell: &Mutex<Option<L::Socket>>,
        config: &TcpConfig,
    ) {
        let slot = &self.slots[slot_idx];
        loop {
            let wait = slot.wakeup.wait();
            let mut socket = if let Some(socket) = socket_cell.lock(|slot| slot.take()) {
                socket
            } else if let Some(addr) = self.with_state(|s| match s.slots[slot_idx].peer {
                PeerState::Connecting(addr) => Some(addr),
                _ => None,
            }) {
                match self
                    .connect_pending_slot(sockets, socket_cell, slot_idx, addr, config)
                    .await
                {
                    Some(socket) => socket,
                    None => continue,
                }
            } else {
                wait.await;
                continue;
            };

            if let Err(e) = socket.set_keep_alive(config.keep_alive) {
                let addr = self.with_state(|s| s.slots[slot_idx].peer.addr());
                warn!("TCP set_keep_alive failed for {:?}: {:?}", addr, e);
            }

            self.with_state_mut(|s| {
                s.slots[slot_idx].last_activity = Instant::now();
                s.slots[slot_idx].rx_ready = false;
                s.slots[slot_idx].close_requested = false;
            });
            {
                let mut rx = slot.rx.lock().await;
                rx.reset();
            }

            let send_too_large = self.run_peer(slot_idx, &mut socket, config).await;

            if send_too_large {
                self.send_message_too_large(slot_idx, &mut socket, config)
                    .await;
            }

            close_socket(&mut socket, config).await;
            drop(socket);

            self.reset_slot(slot_idx, true).await;
        }
    }

    async fn reset_slot(&self, slot_idx: usize, notify_closed: bool) {
        let closed_addr = self.with_state_mut(|s| {
            let addr = if notify_closed {
                s.slots[slot_idx].peer.addr()
            } else {
                None
            };
            s.slots[slot_idx].reset();
            if let Some(addr) = addr {
                s.push_closed_peer(addr);
            }
            addr
        });
        {
            let mut rx = self.slots[slot_idx].rx.lock().await;
            rx.reset();
        }
        self.slots[slot_idx].with_tx_mut(|tx| tx.reset());
        self.slots[slot_idx].tx_space_available.notify();
        self.slot_freed.notify();
        if closed_addr.is_some() {
            self.rx_available.notify();
        }
    }

    fn next_deadline(
        last_activity: Instant,
        tx_queued_at: Option<Instant>,
        config: &TcpConfig,
    ) -> Option<Instant> {
        let idle_deadline = config.idle_timeout.map(|t| last_activity + t);
        let send_deadline = tx_queued_at.map(|queued_at| queued_at + config.send_timeout);
        match (idle_deadline, send_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn mark_rx_ready(&self, slot_idx: usize) {
        self.with_state_mut(|s| {
            s.slots[slot_idx].rx_ready = true;
        });
        self.rx_available.notify();
    }

    fn handle_rx_outcome(
        &self,
        slot_idx: usize,
        outcome: RxOutcome,
        rx_guard: Option<IfMultiMutexGuard<'_, Frame<N>>>,
    ) -> PeerAction {
        match outcome {
            RxOutcome::Read(Ok(0) | Err(_)) => PeerAction::Close {
                send_too_large: false,
            },
            RxOutcome::Read(Ok(count)) => {
                self.with_state_mut(|s| s.slots[slot_idx].last_activity = Instant::now());
                if let Some(mut rx) = rx_guard {
                    if rx.advance(count).is_err() {
                        return PeerAction::Close {
                            send_too_large: true,
                        };
                    }
                    if rx.is_complete() {
                        drop(rx);
                        self.mark_rx_ready(slot_idx);
                    }
                }
                PeerAction::Continue
            }
            RxOutcome::Consumed => PeerAction::Continue,
        }
    }

    fn handle_tx_outcome(&self, slot_idx: usize, outcome: TxOutcome) -> PeerAction {
        match outcome {
            TxOutcome::Wrote(Ok(0) | Err(_)) => PeerAction::Close {
                send_too_large: false,
            },
            TxOutcome::Wrote(Ok(count)) => {
                let tx_pending = self.slots[slot_idx].with_tx_mut(|tx| {
                    tx.advance(count);
                    !tx.is_empty()
                });
                self.with_state_mut(|s| {
                    s.slots[slot_idx].last_activity = Instant::now();
                    s.slots[slot_idx].tx_pending = tx_pending;
                });
                self.slots[slot_idx].tx_space_available.notify();
                PeerAction::Continue
            }
            TxOutcome::Changed => PeerAction::Continue,
        }
    }

    async fn run_peer<S: TcpNetworkSocket>(
        &self,
        slot_idx: usize,
        socket: &mut S,
        config: &TcpConfig,
    ) -> bool {
        let slot = &self.slots[slot_idx];
        let (mut rx_sock, mut tx_sock) = socket.split();
        let mut tx_chunk = [0u8; 256];

        loop {
            let rx_wait = slot.rx_consumed.wait();
            let tx_wait = slot.tx_changed.wait();

            let (rx_ready, last_activity, close_requested) = self.with_state(|s| {
                let st = &s.slots[slot_idx];
                (st.rx_ready, st.last_activity, st.close_requested)
            });

            if close_requested {
                return false;
            }

            let mut rx_guard = if !rx_ready {
                let rx = slot.rx.lock().await;
                if rx.is_complete() {
                    drop(rx);
                    self.mark_rx_ready(slot_idx);
                    continue;
                }
                Some(rx)
            } else {
                None
            };

            let (tx_len, tx_queued_at) =
                slot.with_tx(|tx| (tx.copy_chunk(&mut tx_chunk), tx.queued_at()));

            let deadline = Self::next_deadline(last_activity, tx_queued_at, config);

            let outcome = select3(
                pin!(async {
                    if let Some(rx) = rx_guard.as_mut() {
                        RxOutcome::Read(rx_sock.read(rx.next_read_buf_mut()).await)
                    } else {
                        rx_wait.await;
                        RxOutcome::Consumed
                    }
                }),
                pin!(async {
                    if tx_len > 0 {
                        TxOutcome::Wrote(tx_sock.write(&tx_chunk[..tx_len]).await)
                    } else {
                        tx_wait.await;
                        TxOutcome::Changed
                    }
                }),
                pin!(async {
                    match deadline {
                        Some(d) => Timer::at(d).await,
                        None => pending().await,
                    }
                }),
            )
            .await;

            let action = match outcome {
                Either3::First(rx_outcome) => {
                    self.handle_rx_outcome(slot_idx, rx_outcome, rx_guard)
                }
                Either3::Second(tx_outcome) => self.handle_tx_outcome(slot_idx, tx_outcome),
                Either3::Third(()) => PeerAction::Close {
                    send_too_large: false,
                },
            };
            if let PeerAction::Close { send_too_large } = action {
                return send_too_large;
            }
        }
    }

    async fn send_message_too_large<S: TcpNetworkSocket>(
        &self,
        slot_idx: usize,
        socket: &mut S,
        config: &TcpConfig,
    ) {
        let slot = &self.slots[slot_idx];

        // No more messages for a connection that closes
        self.with_state_mut(|s| s.slots[slot_idx].close_requested = true);

        if let Ok((buf, len)) = encode_message_too_large_frame() {
            let (_, mut tx_sock) = socket.split();
            let _ = with_timeout(config.send_timeout, async {
                // The queued frames go first, as the first of them may be partly written
                let mut chunk = [0u8; 64];
                loop {
                    let count = slot.with_tx(|tx| tx.copy_chunk(&mut chunk));
                    if count == 0 {
                        break;
                    }
                    match tx_sock.write(&chunk[..count]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => slot.with_tx_mut(|tx| tx.advance(n)),
                    }
                }

                let mut written = 0;
                while written < len {
                    match tx_sock.write(&buf[written..len]).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => written += n,
                    }
                }
            })
            .await;
        }
    }

    pub(super) async fn wait_available(&self) -> Result<(), NetworkError> {
        loop {
            let notif = self.rx_available.wait();
            if self.with_state(|s| s.any_rx_ready()) {
                return Ok(());
            }
            notif.await;
        }
    }

    pub(super) async fn wait_available_or_closed(&self) -> Result<Option<Address>, NetworkError> {
        loop {
            let notif = self.rx_available.wait();
            enum ReadyEvent {
                Closed(SocketAddr),
                RxReady,
                None,
            }
            let event = self.with_state_mut(|s| {
                if let Some(addr) = s.pop_closed_peer() {
                    ReadyEvent::Closed(addr)
                } else if s.any_rx_ready() {
                    ReadyEvent::RxReady
                } else {
                    ReadyEvent::None
                }
            });
            match event {
                ReadyEvent::Closed(addr) => return Ok(Some(Address::Tcp(addr))),
                ReadyEvent::RxReady => return Ok(None),
                ReadyEvent::None => notif.await,
            }
        }
    }

    pub(super) async fn recv_from(
        &self,
        buffer: &mut [u8],
    ) -> Result<(usize, Address), NetworkError> {
        loop {
            self.wait_available().await?;

            let Some(slot_idx) = self.with_state_mut(|s| s.next_rx_ready_slot()) else {
                continue;
            };

            let mut rx = self.slots[slot_idx].rx.lock().await;
            let Some(addr) = self.with_state(|s| {
                s.slots[slot_idx]
                    .rx_ready
                    .then(|| s.slots[slot_idx].connected_addr())
                    .flatten()
            }) else {
                continue;
            };

            let result = if let Some(message) = rx.message() {
                let len = message.len();
                if len > buffer.len() {
                    rx.reset();
                    self.with_state_mut(|s| {
                        s.slots[slot_idx].rx_ready = false;
                        s.slots[slot_idx].close_requested = true;
                    });
                    self.slots[slot_idx].tx_changed.notify();
                    self.slots[slot_idx].rx_consumed.notify();
                    Err(NetworkError::new(NetworkErrorCode::BufferTooSmall))
                } else {
                    buffer[..len].copy_from_slice(message);
                    rx.reset();
                    self.with_state_mut(|s| {
                        s.slots[slot_idx].rx_ready = false;
                    });
                    self.slots[slot_idx].rx_consumed.notify();
                    Ok(Some((len, Address::Tcp(addr))))
                }
            } else {
                Ok(None)
            };
            drop(rx);

            if let Some(pkt) = result? {
                return Ok(pkt);
            }
        }
    }

    async fn wait_until_deadline(
        wait: impl Future<Output = ()>,
        deadline: Instant,
    ) -> Result<(), NetworkError> {
        if Instant::now() >= deadline {
            return Err(NetworkErrorCode::ResourceExhausted.into());
        }
        if matches!(
            select(pin!(wait), pin!(Timer::at(deadline))).await,
            Either::Second(())
        ) {
            return Err(NetworkErrorCode::ResourceExhausted.into());
        }
        Ok(())
    }

    async fn acquire_slot_for_send(
        &self,
        addr: SocketAddr,
        deadline: Instant,
    ) -> Result<usize, NetworkError> {
        loop {
            let freed_wait = self.slot_freed.wait();

            enum SlotAlloc {
                Found(usize),
                NewConnecting(usize),
                EvictAndWait(usize),
                Wait,
            }

            let alloc = self.with_state_mut(|s| {
                if let Some(idx) = s.find_peer(addr) {
                    return SlotAlloc::Found(idx);
                }
                if let Some(idx) = s.find_idle() {
                    s.slots[idx].peer = PeerState::Connecting(addr);
                    s.slots[idx].last_activity = Instant::now();
                    s.slots[idx].close_requested = false;
                    s.slots[idx].authenticated = false;
                    s.remove_closed_peer(addr);
                    return SlotAlloc::NewConnecting(idx);
                }
                if let Some(evict_idx) = s.find_evictable() {
                    s.slots[evict_idx].close_requested = true;
                    return SlotAlloc::EvictAndWait(evict_idx);
                }
                SlotAlloc::Wait
            });

            match alloc {
                SlotAlloc::Found(idx) => return Ok(idx),
                SlotAlloc::NewConnecting(idx) => {
                    self.slots[idx].wakeup.notify();
                    return Ok(idx);
                }
                SlotAlloc::EvictAndWait(evict_idx) => {
                    self.slots[evict_idx].tx_changed.notify();
                }
                SlotAlloc::Wait => {}
            }

            Self::wait_until_deadline(freed_wait, deadline).await?;
        }
    }

    async fn enqueue_tx_frame(
        &self,
        slot_idx: usize,
        addr: SocketAddr,
        data: &[u8],
        deadline: Instant,
    ) -> Result<(), NetworkError> {
        let authenticated = is_encrypted_matter_frame(data);
        loop {
            let space_wait = self.slots[slot_idx].tx_space_available.wait();

            let enqueued = self.with_state_mut(|s| {
                let st = &mut s.slots[slot_idx];
                if st.peer.addr() != Some(addr) || st.close_requested {
                    return Err(NetworkError::new(NetworkErrorCode::ResourceExhausted));
                }
                self.slots[slot_idx].with_tx_mut(|tx| {
                    if tx.free() < FRAME_HDR_LEN + data.len() {
                        return Ok(false);
                    }
                    tx.enqueue(data)?;
                    st.tx_pending = true;
                    if authenticated {
                        st.authenticated = true;
                    }
                    Ok(true)
                })
            })?;

            if enqueued {
                return Ok(());
            }

            Self::wait_until_deadline(space_wait, deadline).await?;
        }
    }

    pub(super) async fn send_to(
        &self,
        data: &[u8],
        address: Address,
        config: &TcpConfig,
    ) -> Result<(), NetworkError> {
        let Address::Tcp(addr) = address else {
            return Err(NetworkErrorCode::NoNetworkInterface.into());
        };
        if data.is_empty() || data.len() > N {
            return Err(NetworkErrorCode::BufferTooSmall.into());
        }

        let deadline = Instant::now() + config.send_timeout;
        let slot_idx = self.acquire_slot_for_send(addr, deadline).await?;
        self.enqueue_tx_frame(slot_idx, addr, data, deadline)
            .await?;
        self.slots[slot_idx].tx_changed.notify();
        yield_now().await;
        Ok(())
    }

    #[inline]
    pub(super) fn with_state<R>(&self, f: impl FnOnce(&SharedState<SLOTS>) -> R) -> R {
        self.state.lock(|state| f(&*state))
    }

    #[inline]
    fn with_state_mut<R>(&self, f: impl FnOnce(&mut SharedState<SLOTS>) -> R) -> R {
        self.state.lock(f)
    }
}

/// Close `socket` gracefully, and reset it if the peer does not acknowledge in time
async fn close_socket<S: TcpNetworkSocket>(socket: &mut S, config: &TcpConfig) {
    if with_timeout(config.close_timeout, socket.close())
        .await
        .is_err()
    {
        let _ = with_timeout(config.close_timeout, socket.abort()).await;
    }
}

fn encode_message_too_large_frame() -> Result<([u8; 64], usize), NetworkError> {
    let mut buf = [0u8; 64];
    let mut wb = WriteBuf::new(&mut buf[FRAME_HDR_LEN..]);
    let plain = PlainHdr::new();
    plain
        .encode(&mut wb)
        .map_err(|_| NetworkErrorCode::BufferTooSmall)?;
    let mut proto = ProtoHdr::new();
    proto.set_initiator();
    proto.proto_id = PROTO_ID_SECURE_CHANNEL;
    proto.proto_opcode = OpCode::StatusReport as u8;
    proto
        .encode(&mut wb)
        .map_err(|_| NetworkErrorCode::BufferTooSmall)?;
    StatusReport {
        general_code: GeneralCode::MessageTooLarge,
        proto_id: PROTO_ID_SECURE_CHANNEL as u32,
        proto_code: 0,
        proto_data: &[],
    }
    .write(&mut wb)
    .map_err(|_| NetworkErrorCode::BufferTooSmall)?;
    let payload_len = wb.as_slice().len();
    let hdr = encode_frame_header(payload_len)?;
    buf[..FRAME_HDR_LEN].copy_from_slice(&hdr);
    Ok((buf, FRAME_HDR_LEN + payload_len))
}
