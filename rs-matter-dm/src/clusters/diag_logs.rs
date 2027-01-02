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

//! The Diagnostic Logs cluster (server role): it answers `RetrieveLogsRequest`
//! by handing back a device log - either *inline* in the response payload, or,
//! for larger logs, *streamed over BDX*.
//!
//! Unlike the OTA Provider (which serves an image as the BDX *responder* once a
//! requestor opens the transfer), the Diagnostic Logs server is the BDX
//! *initiator and sender*: on a `RetrieveLogsRequest` with `RequestedProtocol =
//! BDX`, the node opens a fresh BDX exchange back to the requestor and uploads
//! the log to it (see [`Exchange::upload`](crate::bdx::BdxUploadInitiator::upload)).
//!
//! # Inline vs BDX, and the response timing
//!
//! A log that fits in the response (up to [`MAX_INLINE_LOG`] bytes) is returned
//! inline. A larger one is streamed over BDX when the requestor asks for it.
//!
//! Per the Matter spec the command response is sent the moment the BDX transfer
//! is *accepted* (the `SendAccept`), not when it completes - so the requestor
//! learns the outcome (`Success` once accepted, `Denied` if the receiver refuses
//! the `SendInit`) while the blocks are still being streamed, and a *second*
//! request arriving mid-transfer is told `Busy`. To honor that, the handshake is
//! done inline (so the response can reflect it) but the block streaming runs in
//! the background, driven by this handler's [`run`](DiagLogsHandler::run)
//! task (the same `run` hook the data model already polls). At most one BDX
//! transfer is in flight at a time.
//!
//! The log bytes themselves come from a user-supplied [`DiagLogs`]
//! (one log per [`IntentEnum`]).
//!
//! # Client (controller) side
//!
//! The cluster's *client* (the controller requesting logs) lives in the
//! [`client`] submodule: it sends `RetrieveLogsRequest` via the generated
//! `DiagnosticLogsClient` proxy and, for a BDX transfer, receives the pushed log
//! with [`client::DiagLogsBdxHandler`] (the mirror of the server-side
//! [`OtaBdxHandler`](crate::dm::clusters::ota_prov::OtaBdxHandler)).

use core::future::Future;
use core::num::NonZeroU8;

use crate::bdx::{max_tx_block_size, BdxError, BdxStatusErrorCode, BdxUploadInitiator};
use crate::dm::{Cluster, Dataver, DmError, HandlerContext, InvokeContext, RunError};
use crate::im::ImStatusErrorCode;
use crate::sc::ExchangeInitiator as _;
use crate::tlv::{Octets, TLVBuilderParent};
use crate::transport::exchange::Exchange;
use crate::utils::storage::pooled::ByteBuffers;
use crate::utils::storage::String;
use crate::utils::sync::blocking::Mutex;
use crate::utils::sync::{MaybeSend, MaybeSendSync, Notification, Signal};
use crate::{with, Matter};
use rs_matter_node::Transaction as _;

pub use crate::dm::clusters::decl::diagnostic_logs::*;

/// The cluster *client* side (the controller fetching logs): receiving a log a
/// device pushes over BDX.
pub mod client;

/// The maximum number of bytes a log may have to be returned *inline* (in the
/// `RetrieveLogsResponse` `LogContent` field). A larger log is streamed over BDX
/// (when requested) or truncated to this size (when an inline response is
/// requested). Matches the `LogContent` field's max length, per the Matter spec.
pub const MAX_INLINE_LOG: usize = 1024;

/// The maximum supported BDX file designator length, per the Matter spec.
const MAX_FILE_DESIGNATOR: usize = 32;

/// The log bytes a [`DiagLogsHandler`] hands back, addressed by [`IntentEnum`]
/// (`EndUserSupport`, `NetworkDiag`, `CrashLogs`). The same source feeds both the
/// inline response and the BDX stream, so a single implementation covers every
/// flavor and both delivery paths - e.g. return a stored crash core dump for
/// [`IntentEnum::CrashLogs`].
pub trait DiagLogs: MaybeSendSync {
    /// The total size, in bytes, of the log for `intent`, or `None` if the node
    /// has no such log (the cluster answers `NoLogs`).
    ///
    /// The size decides the delivery path: a log up to [`MAX_INLINE_LOG`] bytes
    /// is returned inline; a larger one is streamed over BDX when the requestor
    /// asks for it (and is otherwise truncated to an inline response).
    fn size(&self, intent: IntentEnum) -> impl Future<Output = Option<u64>> + MaybeSend;

    /// Read up to `buf.len()` bytes of the log for `intent` starting at `offset`,
    /// returning the number of bytes read (`0` marks the end of the log). Used
    /// for both the inline response and BDX streaming.
    fn read(
        &self,
        intent: IntentEnum,
        offset: u64,
        buf: &mut [u8],
    ) -> impl Future<Output = Result<usize, DmError>> + MaybeSend;

    /// Called once the `intent` log has been successfully delivered to the
    /// requestor - the inline response built with the content, or the BDX transfer
    /// completed and acknowledged. Override to release a one-shot log (e.g. delete
    /// a crash core dump from flash); the default does nothing.
    ///
    /// It is **not** called when delivery did not happen (`NoLogs`/`Busy`/`Denied`,
    /// or a BDX transfer the requestor aborted), so a log that was not handed over
    /// is preserved for a later retry.
    fn retrieved(&self, _intent: IntentEnum) -> impl Future<Output = ()> + MaybeSend {
        core::future::ready(())
    }
}

impl<T> DiagLogs for &T
where
    T: DiagLogs,
{
    async fn size(&self, intent: IntentEnum) -> Option<u64> {
        T::size(self, intent).await
    }

    async fn read(
        &self,
        intent: IntentEnum,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, DmError> {
        T::read(self, intent, offset, buf).await
    }

    async fn retrieved(&self, intent: IntentEnum) {
        T::retrieved(self, intent).await
    }
}

/// A pending (or in-flight) BDX log upload, handed from the command handler to
/// the background [`run`](DiagLogsHandler::run) task.
struct Job {
    /// The accessing fabric, and the requestor node on it to upload to.
    fab_idx: NonZeroU8,
    node_id: u64,
    /// The BDX file designator the requestor named for the transfer.
    fd: String<MAX_FILE_DESIGNATOR>,
    /// Which log to stream.
    intent: IntentEnum,
}

/// The single-slot state machine coordinating the command handler with the
/// background BDX streamer. At most one transfer is in flight.
enum Bdx {
    /// No transfer; a new request may start one.
    Idle,
    /// A request posted a job that `run` has not yet picked up.
    Requested(Job),
    /// `run` is doing the handshake / streaming the blocks.
    InProgress,
}

/// The server-side handler for the Diagnostic Logs cluster.
///
/// It answers `RetrieveLogsRequest` from the [`DiagLogs`] it is
/// given, returning small logs inline and - when the requestor asks for `BDX` -
/// streaming larger logs over a BDX transfer it initiates back to the requestor.
///
/// `buffers` is a [`ByteBuffers`] pool: one buffer is leased to stage the inline
/// read, and one as large as the largest block (UDP-sized, except over TCP) for
/// the duration of a BDX transfer,
/// so the pool needs at least two buffers to serve an inline request while a BDX
/// transfer is in flight. When no buffer is free, the request is answered with
/// `Busy`.
///
/// The handler's [`run`](Self::run) hook must be polled (the data model does this
/// for the handler tree it is given) for BDX streaming to make progress.
pub struct DiagLogsHandler<'a, B, P> {
    dataver: Dataver,
    matter: &'a Matter<'a>,
    buffers: B,
    logs: P,
    /// The BDX transfer slot.
    bdx: Mutex<Bdx>,
    /// Wakes [`run`](Self::run) when a job is posted.
    job_posted: Notification,
    /// Carries the handshake outcome (`true` = accepted) from `run` back to the
    /// command handler awaiting it, atomically with the wakeup.
    handshake: Signal<Option<bool>>,
}

impl<'a, B, P> DiagLogsHandler<'a, B, P> {
    /// Create a new handler backed by the given staging-buffer pool and log
    /// provider, sending the logs of `matter`.
    pub const fn new(dataver: Dataver, matter: &'a Matter<'a>, buffers: B, logs: P) -> Self {
        Self {
            dataver,
            matter,
            buffers,
            logs,
            bdx: Mutex::new(Bdx::Idle),
            job_posted: Notification::new(),
            handshake: Signal::new(None),
        }
    }

    /// Adapt this handler to the generic `rs-matter` `AsyncHandler` trait.
    pub const fn adapt(self) -> HandlerAsyncAdaptor<Self> {
        HandlerAsyncAdaptor(self)
    }
}

impl<B, P> DiagLogsHandler<'_, B, P>
where
    B: ByteBuffers,
    P: DiagLogs,
{
    /// Fill `buf` from the `intent` log starting at `offset`, looping until it is
    /// full or the log ends, so only the final read of a transfer is ever short.
    /// Returns the number of bytes read (`< buf.len()` only at end-of-log).
    async fn fill(
        &self,
        intent: IntentEnum,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, DmError> {
        let mut filled = 0;

        while filled < buf.len() {
            // `checked_add`: a buggy `size`/`read` could push the running offset
            // near `u64::MAX`, where `offset + filled` would overflow.
            let read_offset = offset
                .checked_add(filled as u64)
                .ok_or(ImStatusErrorCode::Failure)?;
            let n = self
                .logs
                .read(intent, read_offset, &mut buf[filled..])
                .await?;
            if n == 0 {
                break;
            }
            // Guard a misbehaving `read` that reports more than the slice it was
            // handed - otherwise `filled` overruns `buf` and the next slice panics.
            if n > buf.len() - filled {
                return Err(ImStatusErrorCode::Failure.into());
            }

            filled += n;
        }

        Ok(filled)
    }

    /// Return the `intent` log inline (truncated to [`MAX_INLINE_LOG`]) with the
    /// given `status`.
    async fn reply_inline<Q: TLVBuilderParent>(
        &self,
        intent: IntentEnum,
        status: StatusEnum,
        response: RetrieveLogsResponseBuilder<Q>,
    ) -> Result<Q, DmError> {
        let Some(mut buf) = self.buffers.get(MAX_INLINE_LOG).await else {
            return reply_status(response, StatusEnum::Busy);
        };

        let n = self.fill(intent, 0, &mut buf).await?;

        let result = response
            .status(status)?
            .log_content(Octets(&buf[..n]))?
            .utc_time_stamp(None)?
            .time_since_boot(None)?
            .end()?;

        // The content is now copied into the response; the log has been delivered
        // inline, so let the provider release it (e.g. drop a one-shot crash dump).
        self.logs.retrieved(intent).await;

        Ok(result)
    }

    /// Perform one background BDX transfer for `job`: open the exchange, do the
    /// handshake (reporting its outcome to the waiting command handler via
    /// [`handshake`](Self::handshake)), then stream the log to completion.
    ///
    /// Returns whether the log was delivered: `false`, having logged why, if the transfer
    /// could not even be asked for.
    async fn run_transfer(&self, ctx: &impl HandlerContext, job: &Job) -> Result<bool, BdxError> {
        let exchange =
            match Exchange::initiate(self.matter, ctx.crypto(), job.fab_idx, job.node_id).await {
                Ok(exchange) => exchange,
                Err(e) => {
                    warn!(
                        "Diagnostic logs transfer: cannot reach the requestor: {:?}",
                        e
                    );
                    self.handshake.signal(false);
                    return Ok(false);
                }
            };

        // A staging buffer for the largest block the exchange carries
        let buf = match max_tx_block_size(&exchange) {
            Ok(len) => self.buffers.get(len as usize).await,
            Err(_) => None,
        };

        let Some(mut buf) = buf else {
            warn!("Diagnostic logs transfer: no free buffer");
            self.handshake.signal(false);
            return Ok(false);
        };

        let mut writer = match exchange.upload(&mut buf, job.fd.as_bytes(), None).await {
            Ok(writer) => writer,
            // The requestor refused the transfer (or it could not be set up): the
            // command handler turns this into `Denied`.
            Err(e) => {
                self.handshake.signal(false);
                return Err(e);
            }
        };

        // Handshake accepted: the command handler can now answer `Success`.
        self.handshake.signal(true);

        let mut offset = 0;

        loop {
            let n = match self.fill(job.intent, offset, writer.block_buf()).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    error!("Cannot read the log: {:?}", err);

                    return Err(writer
                        .abort(BdxStatusErrorCode::TransferFailedUnknownError)
                        .await);
                }
            };

            writer.commit(n).await?;

            offset += n as u64;
        }

        writer.finish().await?;

        Ok(true)
    }
}

impl<B, P> ClusterAsyncHandler for DiagLogsHandler<'_, B, P>
where
    B: ByteBuffers,
    P: DiagLogs,
{
    const CLUSTER: Cluster<'static> = FULL_CLUSTER.with_attrs(with!(required));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    async fn handle_retrieve_logs_request<Q: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: RetrieveLogsRequestRequest<'_>,
        response: RetrieveLogsResponseBuilder<Q>,
    ) -> Result<Q, DmError> {
        // An unknown enum in a command field is a malformed command.
        let intent = request
            .intent()
            .map_err(|_| ImStatusErrorCode::InvalidCommand)?;
        let protocol = request
            .requested_protocol()
            .map_err(|_| ImStatusErrorCode::InvalidCommand)?;
        let file_designator = request.transfer_file_designator()?;

        // A BDX request must carry a file designator within the length limit;
        // reject a malformed one up front (regardless of whether a log exists).
        if matches!(protocol, TransferProtocolEnum::BDX) {
            match file_designator {
                None => return Err(ImStatusErrorCode::InvalidCommand.into()),
                Some(fd) if fd.len() > MAX_FILE_DESIGNATOR => {
                    return Err(ImStatusErrorCode::ConstraintError.into());
                }
                _ => {}
            }
        }

        // No log for this intent: nothing to return.
        let Some(size) = self.logs.size(intent).await else {
            return reply_status(response, StatusEnum::NoLogs);
        };

        // Stream over BDX only when the requestor asked for it and the log is too
        // big to fit in the response. A log that fits is delivered inline even when
        // BDX was requested (cheaper for both sides) - reported as `Exhausted`.
        if !matches!(protocol, TransferProtocolEnum::BDX) || size <= MAX_INLINE_LOG as u64 {
            let status = if matches!(protocol, TransferProtocolEnum::ResponsePayload) {
                // An inline request always succeeds (the content is truncated to fit).
                StatusEnum::Success
            } else {
                // The whole log fit in the response, so no transfer was needed.
                StatusEnum::Exhausted
            };
            return self.reply_inline(intent, status, response).await;
        }

        // BDX. Validated above to be present and within the length limit.
        let fd = unwrap!(file_designator);

        // The requestor is the peer of the exchange the command arrived on;
        // capture it so the background streamer can open an exchange back to it.
        let fab_idx = NonZeroU8::new(ctx.cmd().fab_idx).ok_or(ImStatusErrorCode::Failure)?;
        let node_id = ctx
            .transaction_id()
            .peer_node_id(self.matter)?
            .ok_or(ImStatusErrorCode::Failure)?;

        let mut fd_str = String::new();
        // Length already bounded to `MAX_FILE_DESIGNATOR` above.
        unwrap!(fd_str.push_str(fd));

        let job = Job {
            fab_idx,
            node_id,
            fd: fd_str,
            intent,
        };

        // Claim the single transfer slot; if one is already in flight, we are busy.
        let claimed = self.bdx.lock(|state| {
            if matches!(&*state, Bdx::Idle) {
                *state = Bdx::Requested(job);
                true
            } else {
                false
            }
        });

        if !claimed {
            return reply_status(response, StatusEnum::Busy);
        }

        self.job_posted.notify();

        // Wait for `run` to perform the handshake and report its outcome; the
        // blocks stream in the background afterwards.
        let status = if self.handshake.wait_signalled().await {
            StatusEnum::Success
        } else {
            StatusEnum::Denied
        };

        reply_status(response, status)
    }

    async fn run(&self, ctx: impl HandlerContext) -> Result<(), RunError> {
        loop {
            self.job_posted.wait().await;

            // Take the posted job and mark the slot in-flight (so concurrent
            // requests get `Busy` until the transfer finishes).
            let job = self.bdx.lock(|state| {
                match core::mem::replace(&mut *state, Bdx::InProgress) {
                    Bdx::Requested(job) => Some(job),
                    // Spurious wakeup: restore and keep waiting.
                    other => {
                        *state = other;
                        None
                    }
                }
            });

            let Some(job) = job else {
                continue;
            };

            let result = self.run_transfer(&ctx, &job).await;

            // Free the slot for the next request.
            self.bdx.lock(|bdx| *bdx = Bdx::Idle);

            // A failed transfer is, in practice, the requestor aborting it with a
            // Secure Channel `StatusReport` (mid-handshake or mid-data); mirror the
            // "StatusReport Error" wording CHIP uses, with the concrete error
            // appended for diagnostics.
            match result {
                Ok(true) => {
                    info!("Diagnostic logs transfer: Success");
                    // Fully delivered and acknowledged: let the provider release
                    // the log (e.g. delete a one-shot crash dump from flash).
                    self.logs.retrieved(job.intent).await;
                }
                Ok(false) => (),
                Err(e) => warn!("Diagnostic logs transfer: StatusReport Error: {:?}", e),
            }
        }
    }
}

/// Build a `RetrieveLogsResponse` carrying just `status` and an empty
/// `LogContent` (used for `NoLogs`/`Busy`/`Denied` and for accepted BDX
/// transfers, where the bytes travel out-of-band).
fn reply_status<Q: TLVBuilderParent>(
    response: RetrieveLogsResponseBuilder<Q>,
    status: StatusEnum,
) -> Result<Q, DmError> {
    Ok(response
        .status(status)?
        .log_content(Octets(&[]))?
        .utc_time_stamp(None)?
        .time_since_boot(None)?
        .end()?)
}
