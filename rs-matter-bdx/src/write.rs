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

//! The *send* side of the BDX streaming engine: the [`BdxWriter`] handle and the
//! two ways to obtain one - [`BdxUploadInitiator`] (initiate an upload) and
//! [`BdxDownloadResponder`] (respond to a peer's download).

use crate::utils::io;

use super::nego::*;
use super::*;

/// A writer over a BDX transfer - the Sender side.
///
/// Obtained from [`Exchange::upload`](BdxUploadInitiator::upload) on the initiating side, or
/// from [`BdxDownloadResponder::reply`] on the responding side. [`write`](Self::write)
/// stages and sends the data, driving the protocol as needed;
/// [`finish`](Self::finish) flushes the final block and completes the transfer.
/// It also implements [`io::Write`] (delegating to the inherent
/// `write`).
///
/// The caller supplies the staging buffer `buf`, which doubles as the upper bound
/// on the block size (so there is no hidden, MCU-unfriendly internal allocation).
/// It must be non-empty.
pub struct BdxWriter<'a, 'b> {
    exchange: Exchange<'a>,
    drive: Drive,
    /// The caller-provided staging buffer. At most `max_block_size` of its bytes
    /// hold the block currently being assembled.
    buf: &'b mut [u8],
    max_block_size: usize,
    /// Driver: the counter for the next block to send. Follower: the expected
    /// counter of the next `BlockQuery`.
    counter: u32,
    block_len: usize,
    /// The error that ended the transfer, if any.
    failed: Option<BdxErrorCode>,
}

impl<'a, 'b> BdxWriter<'a, 'b> {
    pub(super) fn new(
        exchange: Exchange<'a>,
        drive: Drive,
        buf: &'b mut [u8],
        max_block_size: u16,
    ) -> Self {
        // We can never stage more than the buffer holds; negotiation already
        // bounded `max_block_size`, but clamp defensively.
        let max_block_size = (max_block_size as usize).min(buf.len());

        Self {
            exchange,
            drive,
            buf,
            max_block_size,
            counter: 0,
            block_len: 0,
            failed: None,
        }
    }

    /// Stage and send `data`, returning the number of bytes accepted (`< data.len()`
    /// only when the current block fills; call again with the remainder).
    ///
    /// An error ends the transfer. If there is no more data to send because it cannot be
    /// read, end it with [`abort`](Self::abort).
    ///
    /// This is also the [`io::Write`] implementation; the inherent
    /// method is kept so callers need not import the trait.
    pub async fn write(&mut self, data: &[u8]) -> Result<usize, BdxError> {
        if data.is_empty() {
            return Ok(0);
        }

        let space = self.max_block_size - self.block_len;
        let n = space.min(data.len());
        self.buf[self.block_len..self.block_len + n].copy_from_slice(&data[..n]);
        self.block_len += n;

        if self.block_len == self.max_block_size {
            self.send_block(false).await?;
        }

        Ok(n)
    }

    /// The largest block this writer will send (and the length of the buffer
    /// returned by [`block_buf`](Self::block_buf)).
    pub fn max_block_size(&self) -> usize {
        self.max_block_size
    }

    /// The writer's own staging buffer (exactly [`max_block_size`](Self::max_block_size)
    /// bytes), to be filled in place and then sent with [`commit`](Self::commit).
    ///
    /// This is the zero-extra-buffer alternative to [`write`](Self::write): a
    /// caller streaming from another source (a flash region, a socket) can read
    /// straight into this slice instead of into its own buffer and copying. Do not
    /// interleave it with [`write`](Self::write), which stages into the same space.
    pub fn block_buf(&mut self) -> &mut [u8] {
        &mut self.buf[..self.max_block_size]
    }

    /// Send `len` bytes - previously written into [`block_buf`](Self::block_buf) -
    /// as one block. `len` must not exceed [`max_block_size`](Self::max_block_size).
    pub async fn commit(&mut self, len: usize) -> Result<(), BdxError> {
        if len > self.max_block_size {
            // Truncating here would silently drop the tail of the caller's block;
            // surface the contract violation instead.
            return Err(BdxErrorCode::BufferTooSmall.into());
        }
        self.block_len = len;

        self.send_block(false).await
    }

    /// Flush the final (possibly empty) block and complete the transfer.
    pub async fn finish(mut self) -> Result<(), BdxError> {
        self.send_block(true).await?;

        self.exchange.acknowledge().await?;

        Ok(())
    }

    /// End the transfer before all of it is written, telling the peer why with `status`.
    ///
    /// Returns the error of the transfer: `Aborted(status)`, or the one that ended it
    /// before. Nothing is sent when the transfer is already over.
    pub async fn abort(&mut self, status: BdxStatusErrorCode) -> BdxError {
        if let Some(code) = self.failed {
            return code.into();
        }

        let err = fail(&mut self.exchange, BdxErrorCode::Aborted(status)).await;
        self.failed = Some(err.code());

        err
    }

    /// Send the staged bytes as one block, see [`exchange_block`](Self::exchange_block).
    async fn send_block(&mut self, is_eof: bool) -> Result<(), BdxError> {
        if let Some(code) = self.failed {
            return Err(code.into());
        }

        let result = self.exchange_block(is_eof).await;
        if let Err(err) = &result {
            self.failed = Some(err.code());
        }

        result
    }

    /// Send the staged bytes as one block, driving/awaiting acknowledgement per
    /// the negotiated drive mode.
    async fn exchange_block(&mut self, is_eof: bool) -> Result<(), BdxError> {
        let counter = self.counter;

        if matches!(self.drive, Drive::Follower) {
            // Receiver-driven: wait to be asked for this block.
            self.recv_control(OpCode::BlockQuery, counter).await?;
        }

        let opcode = if is_eof {
            OpCode::BlockEof
        } else {
            OpCode::Block
        };
        let block = Block {
            block_counter: counter,
            data: &self.buf[..self.block_len],
        };
        send(&mut self.exchange, opcode, |wb| block.write(wb)).await?;
        self.block_len = 0;

        if matches!(self.drive, Drive::Driver) {
            let ack = if is_eof {
                OpCode::BlockAckEof
            } else {
                OpCode::BlockAck
            };
            self.recv_control(ack, counter).await?;
        } else if is_eof {
            // Receiver-driven: the receiver acknowledges the final block.
            self.recv_control(OpCode::BlockAckEof, counter).await?;
        }

        self.counter = self.counter.wrapping_add(1);

        Ok(())
    }

    /// Await a specific counter-only control message and validate its counter.
    async fn recv_control(
        &mut self,
        expected: OpCode,
        expected_counter: u32,
    ) -> Result<(), BdxError> {
        recv_hold(&mut self.exchange, |opcode, payload| {
            expect(opcode, expected)?;

            if BlockQuery::parse(payload).map_err(malformed)?.block_counter != expected_counter {
                return Err(BdxErrorCode::Aborted(BdxStatusErrorCode::BadBlockCounter));
            }

            Ok(())
        })
        .await?;

        self.exchange.rx_done()?;

        Ok(())
    }
}

impl io::ErrorType for BdxWriter<'_, '_> {
    type Error = BdxError;
}

impl io::Write for BdxWriter<'_, '_> {
    async fn write(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        BdxWriter::write(self, data).await
    }

    /// Send any staged-but-unsent bytes as a (non-final) block.
    async fn flush(&mut self) -> Result<(), Self::Error> {
        if self.block_len > 0 {
            self.send_block(false).await?;
        }

        Ok(())
    }
}

/// An extension trait for initiating a BDX *upload*: `upload` makes this node the
/// (typically driving) Sender and returns a [`BdxWriter`].
pub trait BdxUploadInitiator<'a> {
    /// Initiate a BDX upload of `file_designator`, negotiate the transfer, and
    /// return a writer ready to stream the data. `buf` is the (non-empty) staging
    /// buffer the writer assembles blocks in; its length bounds the block size.
    ///
    /// `offset` (when `Some` and non-zero) declares that the data written to the
    /// returned writer begins at that byte offset of the file - e.g. to resume an
    /// interrupted upload. The receiver may refuse with
    /// [`StartOffsetNotSupported`](BdxStatusErrorCode::StartOffsetNotSupported); otherwise
    /// the caller is responsible for feeding only the bytes from `offset` onward.
    async fn upload<'b>(
        self,
        buf: &'b mut [u8],
        file_designator: &[u8],
        offset: Option<u64>,
    ) -> Result<BdxWriter<'a, 'b>, BdxError>;
}

impl<'a> BdxUploadInitiator<'a> for Exchange<'a> {
    async fn upload<'b>(
        mut self,
        buf: &'b mut [u8],
        file_designator: &[u8],
        offset: Option<u64>,
    ) -> Result<BdxWriter<'a, 'b>, BdxError> {
        if buf.is_empty() {
            // An empty staging buffer would propose a max block size of 0 and yield
            // a writer that can never make progress; reject it up front.
            return Err(BdxErrorCode::BufferTooSmall.into());
        }

        // We can never send a block larger than our staging buffer or one message.
        let pmbs = buf.len().min(max_tx_block_size(&self)? as usize) as u16;
        send_init(&mut self, OpCode::SendInit, pmbs, offset, file_designator).await?;

        let (tc, mbs, _length) = recv_accept(&mut self, false).await?;

        // We are the sender: we drive iff sender-drive was selected.
        let drive = if tc.sender_drive {
            Drive::Driver
        } else {
            Drive::Follower
        };

        // The receiver may only lower the block size we proposed.
        Ok(BdxWriter::new(self, drive, buf, mbs.min(pmbs)))
    }
}

/// The responding side of a [`download`](super::BdxDownloadInitiator::download): a peer requested a
/// download (sent a `ReceiveInit`), so this node becomes the Sender. Inspect the
/// request via [`fd`](Self::fd), then [`reply`](Self::reply) to obtain a
/// [`BdxWriter`], or [`reject`](Self::reject) it.
pub struct BdxDownloadResponder<'a> {
    exchange: Exchange<'a>,
    transfer_control: TransferControl,
    max_block_size: u16,
    start_offset: u64,
}

impl<'a> BdxDownloadResponder<'a> {
    /// Receive the incoming `ReceiveInit` on `exchange`, holding it until
    /// [`reply`](Self::reply)/[`reject`](Self::reject).
    pub async fn accept(mut exchange: Exchange<'a>) -> Result<Self, BdxError> {
        let (transfer_control, max_block_size, _length, start_offset) =
            recv_init_hold(&mut exchange, OpCode::ReceiveInit).await?;

        Ok(Self {
            exchange,
            transfer_control,
            max_block_size,
            start_offset,
        })
    }

    /// The file designator the initiator requested (borrowed from the held init).
    pub fn fd(&self) -> &[u8] {
        held_fd(&self.exchange)
    }

    /// The byte offset of the file from which the initiator asked the transfer to
    /// begin (`0` for a transfer from the start): the sender should start sending
    /// from here, and advertise the *remaining* length in [`reply`](Self::reply).
    /// Reject with [`StartOffsetNotSupported`](BdxStatusErrorCode::StartOffsetNotSupported)
    /// if the offset cannot be honored.
    pub fn start_offset(&self) -> u64 {
        self.start_offset
    }

    /// The largest block of this transfer: the one the receiver asked for, bounded by
    /// what one message of the exchange carries. A [`reply`](Self::reply) staging
    /// buffer of this length holds every block.
    pub fn max_block_size(&self) -> Result<usize, TransportError> {
        Ok(self
            .max_block_size
            .clamp(1, max_tx_block_size(&self.exchange)?.max(1)) as usize)
    }

    /// Accept the transfer and start sending, staging blocks in the (non-empty)
    /// caller-provided buffer `buf` (its length bounds the block size). `length`
    /// advertises a definite transfer length (enabling the receiver's progress
    /// reporting) when known.
    pub async fn reply<'b>(
        mut self,
        buf: &'b mut [u8],
        length: Option<u64>,
    ) -> Result<BdxWriter<'a, 'b>, BdxError> {
        if buf.is_empty() {
            // Our staging buffer is unusable, so we can never serve a block. Reject
            // the peer gracefully rather than panicking on the block-size clamp below.
            self.reject(BdxStatusErrorCode::TransferFailedUnknownError)
                .await?;
            return Err(BdxErrorCode::BufferTooSmall.into());
        }

        // Prefer to let the initiating receiver drive (its `BdxReader` is the
        // "driving receiver"); otherwise drive ourselves.
        let tc = self.transfer_control;
        let drive = if tc.receiver_drive {
            Drive::Follower
        } else if tc.sender_drive {
            Drive::Driver
        } else {
            let code = BdxErrorCode::Aborted(BdxStatusErrorCode::TransferMethodNotSupported);
            return Err(fail(&mut self.exchange, code).await);
        };

        // Cap the receiver's proposed block size by our staging buffer and one message.
        let cap = buf.len().min(max_tx_block_size(&self.exchange)? as usize) as u16;
        let mbs = self.max_block_size.clamp(1, cap);

        self.exchange.rx_done()?;

        send_accept(
            &mut self.exchange,
            true,
            TransferControl::select(drive == Drive::Driver),
            mbs,
            length,
        )
        .await?;

        Ok(BdxWriter::new(self.exchange, drive, buf, mbs))
    }

    /// Reject the transfer with the given status (e.g. `FileDesignatorUnknown`).
    pub async fn reject(mut self, status: BdxStatusErrorCode) -> Result<(), BdxError> {
        self.exchange.rx_done()?;
        send_status_report(&mut self.exchange, status).await
    }
}
