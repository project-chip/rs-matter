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

//! End-to-end tests of the BDX engine over a real CASE-secured exchange, each
//! transferring a multi-block image and asserting it arrives byte-for-byte:
//!
//! - the `serve`/`download` sink/source engine, and
//! - the streaming `BdxReader`/`BdxWriter` (`download`/`upload` + `accept`).

#![cfg(all(feature = "std", feature = "async-io"))]

#[allow(dead_code)]
mod common;

use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};

use log::warn;

use rs_matter::bdx::{
    self, Bdx, BdxDownloadInitiator, BdxDownloadResponder, BdxError, BdxErrorCode, BdxHandler,
    BdxReader, BdxResponder, BdxStatusErrorCode, BdxUploadInitiator, BdxUploadResponder, BdxWriter,
    ChainedBdxHandler, EmptyBdxHandler,
};
use rs_matter::dm::clusters::ota_prov::{OtaBdxHandler, OtaImages};
use rs_matter::error::Error;
use rs_matter::ota::{OtaError, OtaErrorCode};
use rs_matter::respond::ExchangeHandler;
use rs_matter::sc::{OpCode as ScOpCode, StatusReport};
use rs_matter::transport::exchange::{Exchange, MessageMeta};
use rs_matter::transport::{TransportError, MAX_TX_UDP_PAYLOAD_SIZE};
use rs_matter::utils::futures::{select, Coalesce, Either};
use rs_matter::utils::storage::pooled::PooledBuffers;
use rs_matter::utils::storage::ReadBuf;
use rs_matter::utils::timers::{Duration, Timer};

use crate::common::e2e::new_default_runner;
use crate::common::init_env_logger;

const FILE_DESIGNATOR: &[u8] = b"firmware.ota";

// ---- Streaming API (`BdxReader` / `BdxWriter`) ----

/// Fail (rather than hang) if a streaming operation doesn't make progress.
async fn with_timeout<F, T>(fut: F) -> T
where
    F: Future<Output = T>,
{
    match select(
        core::pin::pin!(fut),
        core::pin::pin!(Timer::after(Duration::from_secs(30))),
    )
    .await
    {
        Either::First(r) => r,
        Either::Second(()) => panic!("BDX streaming operation timed out"),
    }
}

/// Read a whole transfer via `BdxReader`, using a deliberately non-block-aligned
/// buffer to exercise partial-block and cross-block reads.
async fn read_all(reader: &mut BdxReader<'_>) -> Result<Vec<u8>, BdxError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 300];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Write a whole buffer via `BdxWriter`, in non-block-aligned chunks (and
/// honoring the partial-accept return of `write`).
async fn write_all(writer: &mut BdxWriter<'_, '_>, mut data: &[u8]) -> Result<(), BdxError> {
    while !data.is_empty() {
        let n = writer.write(data).await?;
        assert!(n > 0);
        data = &data[n..];
    }
    Ok(())
}

/// Transfer sizes that bracket the streaming block size (1024 B): empty,
/// sub-block, exactly one/two blocks, and the off-by-one neighbours, where the
/// block-buffering and final-`BlockEof` logic is most likely to break.
const STREAM_SIZES: &[usize] = &[0, 1, 1023, 1024, 1025, 2048, 5000];

/// The block size the downloads ask for: the streaming block size.
const BLOCK_SIZE: u16 = 1024;

fn image_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Serve a transfer. An [`ExchangeHandler`] returns only the error of its exchange, and the
/// peer was already told when the transfer fails, so that is only logged.
async fn serve<E: core::fmt::Debug>(
    transfer: impl Future<Output = Result<(), E>>,
) -> Result<(), TransportError> {
    if let Err(err) = transfer.await {
        warn!("Transfer failed: {:?}", err);
    }

    Ok(())
}

/// Responder for the download test: serves the next image (one per accepted
/// exchange) via [`BdxDownloadResponder`], advertising a definite length.
struct DownloadResponder<'a> {
    images: &'a [Vec<u8>],
    next: AtomicUsize,
}

impl ExchangeHandler for DownloadResponder<'_> {
    async fn handle(&self, exchange: Exchange<'_>) -> Result<(), TransportError> {
        serve::<BdxError>(async {
            let image = &self.images[self.next.fetch_add(1, Ordering::Relaxed)];
            let responder = BdxDownloadResponder::accept(exchange).await?;
            assert_eq!(responder.fd(), FILE_DESIGNATOR);
            let mut wbuf = [0u8; 1024];
            let mut writer = responder.reply(&mut wbuf, Some(image.len() as u64)).await?;
            write_all(&mut writer, image).await?;
            writer.finish().await
        })
        .await
    }
}

/// `download`: the initiator drives as the Receiver (`BdxReader`), the responder
/// follows as the Sender (`BdxDownloadResponder` -> `BdxWriter`). Exercises a driving
/// reader and a following writer, across [`STREAM_SIZES`] back-to-back on one
/// session.
#[test]
fn test_bdx_download_streaming() {
    init_env_logger();

    let runner = new_default_runner();
    let images: Vec<Vec<u8>> = STREAM_SIZES.iter().map(|&n| image_of(n)).collect();
    let responder = DownloadResponder {
        images: &images,
        next: AtomicUsize::new(0),
    };

    futures_lite::future::block_on(async {
        select(runner.run_responder(responder), async {
            for image in &images {
                let exchange = runner.initiate_exchange().await?;
                let mut reader = exchange.download(FILE_DESIGNATOR, None, BLOCK_SIZE).await?;
                let received = with_timeout(read_all(&mut reader)).await?;
                assert_eq!(&received, image, "download size {}", image.len());
            }
            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}

/// Responder that serves `image`, noting the block size the transfer settled on.
struct BlockSizeResponder<'a> {
    image: &'a [u8],
    block_size: &'a AtomicUsize,
}

impl ExchangeHandler for BlockSizeResponder<'_> {
    async fn handle(&self, exchange: Exchange<'_>) -> Result<(), TransportError> {
        serve::<BdxError>(async {
            let responder = BdxDownloadResponder::accept(exchange).await?;
            // Room for blocks larger than the one asked for.
            let mut wbuf = [0u8; 4096];
            let mut writer = responder
                .reply(&mut wbuf, Some(self.image.len() as u64))
                .await?;
            self.block_size
                .store(writer.max_block_size(), Ordering::Relaxed);
            write_all(&mut writer, self.image).await?;
            writer.finish().await
        })
        .await
    }
}

/// `download` asks the sender for the block size it is given, as an OTA
/// Requestor must: at most 1024 bytes over a transport other than TCP.
#[test]
fn test_bdx_download_asks_for_the_given_block_size() {
    init_env_logger();

    let runner = new_default_runner();
    let image = image_of(2048);
    let block_size = AtomicUsize::new(0);
    let responder = BlockSizeResponder {
        image: &image,
        block_size: &block_size,
    };

    futures_lite::future::block_on(async {
        select(runner.run_responder(responder), async {
            let exchange = runner.initiate_exchange().await?;
            let mut reader = exchange.download(FILE_DESIGNATOR, None, 512).await?;
            let received = with_timeout(read_all(&mut reader)).await?;
            assert_eq!(received, image);
            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });

    assert_eq!(block_size.load(Ordering::Relaxed), 512);
}

/// The largest block one UDP message carries: its payload minus the block counter.
const MAX_UDP_BLOCK_SIZE: usize = MAX_TX_UDP_PAYLOAD_SIZE - 4;

/// Over UDP, the sender of a download keeps its blocks within one UDP message,
/// even when the receiver asks for more and the staging buffer holds more.
#[test]
fn test_bdx_download_blocks_fit_one_udp_message() {
    init_env_logger();

    let runner = new_default_runner();
    let image = image_of(5000);
    let block_size = AtomicUsize::new(0);
    let responder = BlockSizeResponder {
        image: &image,
        block_size: &block_size,
    };

    futures_lite::future::block_on(async {
        select(runner.run_responder(responder), async {
            let exchange = runner.initiate_exchange().await?;
            let mut reader = exchange.download(FILE_DESIGNATOR, None, 4096).await?;
            let received = with_timeout(read_all(&mut reader)).await?;
            assert_eq!(received, image);
            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });

    assert!(block_size.load(Ordering::Relaxed) <= MAX_UDP_BLOCK_SIZE);
}

/// Over UDP, the sender of an upload keeps its blocks within one UDP message,
/// even when the staging buffer holds more.
#[test]
fn test_bdx_upload_blocks_fit_one_udp_message() {
    init_env_logger();

    let runner = new_default_runner();
    let images = [image_of(5000)];
    let responder = UploadResponder {
        images: &images,
        next: AtomicUsize::new(0),
    };

    futures_lite::future::block_on(async {
        select(runner.run_responder(responder), async {
            let exchange = runner.initiate_exchange().await?;
            let mut wbuf = [0u8; 4096];
            let mut writer = exchange.upload(&mut wbuf, FILE_DESIGNATOR, None).await?;
            assert!(writer.max_block_size() <= MAX_UDP_BLOCK_SIZE);
            with_timeout(async {
                write_all(&mut writer, &images[0]).await?;
                writer.finish().await
            })
            .await?;
            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}

/// Responder that honors a requested start offset: serves `image[start_offset..]`,
/// advertising only the remaining bytes.
struct OffsetDownloadResponder<'a> {
    image: &'a [u8],
}

impl ExchangeHandler for OffsetDownloadResponder<'_> {
    async fn handle(&self, exchange: Exchange<'_>) -> Result<(), TransportError> {
        serve::<BdxError>(async {
            let responder = BdxDownloadResponder::accept(exchange).await?;
            let tail = &self.image[responder.start_offset() as usize..];
            let mut wbuf = [0u8; 1024];
            let mut writer = responder.reply(&mut wbuf, Some(tail.len() as u64)).await?;
            write_all(&mut writer, tail).await?;
            writer.finish().await
        })
        .await
    }
}

/// `download` with a non-zero start offset: the initiator asks to resume from a
/// byte offset, the responder serves the tail and advertises the remaining length.
#[test]
fn test_bdx_download_with_offset() {
    init_env_logger();

    let runner = new_default_runner();
    let image = image_of(5000);
    let offset = 1234u64;
    let responder = OffsetDownloadResponder { image: &image };

    futures_lite::future::block_on(async {
        select(runner.run_responder(responder), async {
            let exchange = runner.initiate_exchange().await?;
            let mut reader = exchange
                .download(FILE_DESIGNATOR, Some(offset), BLOCK_SIZE)
                .await?;
            // The advertised length is the remaining bytes from the offset.
            assert_eq!(reader.len(), Some(image.len() as u64 - offset));
            let received = with_timeout(read_all(&mut reader)).await?;
            assert_eq!(&received, &image[offset as usize..]);
            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}

/// Responder that asserts the upload's declared start offset and reads the tail.
struct OffsetUploadResponder<'a> {
    image: &'a [u8],
    offset: u64,
}

impl ExchangeHandler for OffsetUploadResponder<'_> {
    async fn handle(&self, exchange: Exchange<'_>) -> Result<(), TransportError> {
        serve::<BdxError>(async {
            let responder = BdxUploadResponder::accept(exchange).await?;
            assert_eq!(responder.start_offset(), self.offset);
            let mut reader = responder.reply().await?;
            let received = read_all(&mut reader).await?;
            assert_eq!(&received, &self.image[self.offset as usize..]);
            Ok(())
        })
        .await
    }
}

/// `upload` with a non-zero start offset: the initiator declares it is resuming
/// from a byte offset and streams the tail; the responder sees the offset.
#[test]
fn test_bdx_upload_with_offset() {
    init_env_logger();

    let runner = new_default_runner();
    let image = image_of(5000);
    let offset = 1234u64;
    let responder = OffsetUploadResponder {
        image: &image,
        offset,
    };

    futures_lite::future::block_on(async {
        select(runner.run_responder(responder), async {
            let exchange = runner.initiate_exchange().await?;
            let mut wbuf = [0u8; 1024];
            let mut writer = exchange
                .upload(&mut wbuf, FILE_DESIGNATOR, Some(offset))
                .await?;
            write_all(&mut writer, &image[offset as usize..]).await?;
            writer.finish().await?;
            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}

/// Responder for the upload test: reads the next image (one per accepted exchange)
/// via [`BdxUploadResponder`] and asserts it.
struct UploadResponder<'a> {
    images: &'a [Vec<u8>],
    next: AtomicUsize,
}

impl ExchangeHandler for UploadResponder<'_> {
    async fn handle(&self, exchange: Exchange<'_>) -> Result<(), TransportError> {
        serve::<BdxError>(async {
            let image = &self.images[self.next.fetch_add(1, Ordering::Relaxed)];
            let responder = BdxUploadResponder::accept(exchange).await?;
            assert_eq!(responder.fd(), FILE_DESIGNATOR);
            let mut reader = responder.reply().await?;
            let received = read_all(&mut reader).await?;
            assert_eq!(&received, image, "upload size {}", image.len());
            Ok(())
        })
        .await
    }
}

/// `upload`: the initiator drives as the Sender (`BdxWriter`), the responder
/// follows as the Receiver (`BdxUploadResponder` -> `BdxReader`). Exercises a
/// driving writer and a following reader, across [`STREAM_SIZES`] back-to-back on
/// one session.
#[test]
fn test_bdx_upload_streaming() {
    init_env_logger();

    let runner = new_default_runner();
    let images: Vec<Vec<u8>> = STREAM_SIZES.iter().map(|&n| image_of(n)).collect();
    let responder = UploadResponder {
        images: &images,
        next: AtomicUsize::new(0),
    };

    futures_lite::future::block_on(async {
        select(runner.run_responder(responder), async {
            for image in &images {
                let exchange = runner.initiate_exchange().await?;
                let mut wbuf = [0u8; 1024];
                let mut writer = exchange.upload(&mut wbuf, FILE_DESIGNATOR, None).await?;
                with_timeout(async {
                    write_all(&mut writer, image).await?;
                    writer.finish().await
                })
                .await?;
            }
            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}

// ---- Handler routing (`Bdx` / `BdxHandler`) ----

const SERVE_FD: &[u8] = b"download.img";
const PROCESS_FD: &[u8] = b"upload.log";

/// A [`BdxHandler`] that *serves* (sends) a single image on [`SERVE_FD`].
struct ImageServer {
    image: Vec<u8>,
}

impl BdxHandler for ImageServer {
    async fn handles(&self, responder: &BdxResponder<'_>) -> bool {
        matches!(responder, BdxResponder::Download(_)) && responder.fd() == SERVE_FD
    }

    async fn handle(&self, responder: BdxResponder<'_>) -> Result<(), BdxError> {
        let responder = match responder {
            BdxResponder::Download(responder) => responder,
            other => {
                return other
                    .reject(BdxStatusErrorCode::FileDesignatorUnknown)
                    .await
            }
        };

        let mut wbuf = [0u8; 512];
        let mut writer = responder
            .reply(&mut wbuf, Some(self.image.len() as u64))
            .await?;
        write_all(&mut writer, &self.image).await?;
        writer.finish().await
    }
}

/// A [`BdxHandler`] that *processes* (receives) a single upload on [`PROCESS_FD`],
/// asserting the bytes it receives.
struct LogSink {
    expected: Vec<u8>,
}

impl BdxHandler for LogSink {
    async fn handles(&self, responder: &BdxResponder<'_>) -> bool {
        matches!(responder, BdxResponder::Upload(_)) && responder.fd() == PROCESS_FD
    }

    async fn handle(&self, responder: BdxResponder<'_>) -> Result<(), BdxError> {
        let responder = match responder {
            BdxResponder::Upload(responder) => responder,
            other => {
                return other
                    .reject(BdxStatusErrorCode::FileDesignatorUnknown)
                    .await
            }
        };

        let mut reader = responder.reply().await?;
        let received = read_all(&mut reader).await?;
        assert_eq!(received, self.expected, "processed upload mismatch");

        Ok(())
    }
}

/// A single [`Bdx`] handler fronts two services on `PROTO_ID_BDX`, dispatched by
/// file designator and direction: a download routes to the (sending) image
/// server, an upload to the (receiving) log sink, and an unknown designator is
/// rejected by the chain terminator.
#[test]
fn test_bdx_server_routing() {
    init_env_logger();

    let runner = new_default_runner();

    let download = image_of(2500);
    let upload = image_of(1500);

    let handler = ChainedBdxHandler::new(
        ImageServer {
            image: download.clone(),
        },
        ChainedBdxHandler::new(
            LogSink {
                expected: upload.clone(),
            },
            EmptyBdxHandler,
        ),
    );
    let bdx = Bdx::new(handler);

    futures_lite::future::block_on(async {
        select(runner.run_responder(bdx), async {
            // A download routes to the image server.
            let exchange = runner.initiate_exchange().await?;
            let mut reader = exchange.download(SERVE_FD, None, BLOCK_SIZE).await?;
            let received = with_timeout(read_all(&mut reader)).await?;
            assert_eq!(received, download);

            // An upload routes to the log sink (which asserts the payload).
            let exchange = runner.initiate_exchange().await?;
            let mut wbuf = [0u8; 512];
            let mut writer = exchange.upload(&mut wbuf, PROCESS_FD, None).await?;
            with_timeout(async {
                write_all(&mut writer, &upload).await?;
                writer.finish().await
            })
            .await?;

            // An unknown designator is rejected by the chain terminator.
            let exchange = runner.initiate_exchange().await?;
            let result = with_timeout(async {
                exchange
                    .download(b"unknown.bin", None, BLOCK_SIZE)
                    .await
                    .map(|_| ())
            })
            .await;
            assert_eq!(
                result.unwrap_err().code(),
                BdxErrorCode::Status(BdxStatusErrorCode::FileDesignatorUnknown)
            );

            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}

// ---- Abort / error paths (raw "misbehaving" responders) ----

/// Send a BDX failure `StatusReport` (a Secure Channel `StatusReport` whose
/// payload names the BDX protocol).
async fn send_bdx_status(
    exchange: &mut Exchange<'_>,
    status: BdxStatusErrorCode,
) -> Result<(), Error> {
    exchange
        .send_with(|_, wb| {
            status.as_report().write(wb)?;
            Ok(Some(ScOpCode::StatusReport.meta()))
        })
        .await
}

/// A responder that rejects the transfer at negotiation: it consumes the opening
/// `*Init` and replies with a `StatusReport` instead of an `*Accept`.
struct RejectInitHandler;

impl ExchangeHandler for RejectInitHandler {
    async fn handle(&self, mut exchange: Exchange<'_>) -> Result<(), TransportError> {
        serve::<Error>(async {
            exchange.recv_fetch().await?;
            exchange.rx_done()?;
            send_bdx_status(&mut exchange, BdxStatusErrorCode::FileDesignatorUnknown).await
        })
        .await
    }
}

/// `download` must surface an error when the responder rejects the transfer with a
/// `StatusReport` during negotiation.
#[test]
fn test_bdx_download_rejected_at_negotiation() {
    init_env_logger();

    let runner = new_default_runner();

    futures_lite::future::block_on(async {
        select(runner.run_responder(RejectInitHandler), async {
            let exchange = runner.initiate_exchange().await?;
            let result = with_timeout(async {
                exchange
                    .download(FILE_DESIGNATOR, None, BLOCK_SIZE)
                    .await
                    .map(|_| ())
            })
            .await;
            assert_eq!(
                result.unwrap_err().code(),
                BdxErrorCode::Status(BdxStatusErrorCode::FileDesignatorUnknown)
            );
            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}

/// A responder that accepts a download, sends one block, then aborts mid-stream with
/// a `StatusReport` instead of the next block.
struct AbortMidStreamHandler;

impl ExchangeHandler for AbortMidStreamHandler {
    async fn handle(&self, mut exchange: Exchange<'_>) -> Result<(), TransportError> {
        serve::<Error>(async {
            // Accept the ReceiveInit as a (driving) sender.
            exchange.recv_fetch().await?;
            exchange.rx_done()?;
            exchange
                .send_with(|_, wb| {
                    bdx::TransferAccept {
                        receive: true,
                        transfer_control: bdx::TransferControl {
                            version: bdx::BDX_VERSION,
                            sender_drive: true,
                            receiver_drive: false,
                            async_mode: false,
                        },
                        range_control: bdx::RangeControl::default(),
                        max_block_size: 256,
                        length: 0,
                        metadata: &[],
                    }
                    .write(wb)?;
                    Ok::<_, Error>(Some(bdx::OpCode::ReceiveAccept.into()))
                })
                .await?;

            // Send the first block...
            exchange
                .send_with(|_, wb| {
                    bdx::Block {
                        block_counter: 0,
                        data: b"abcd",
                    }
                    .write(wb)?;
                    Ok::<_, Error>(Some(bdx::OpCode::Block.into()))
                })
                .await?;

            // ...consume its BlockAck, then abort instead of sending the next block.
            exchange.recv_fetch().await?;
            exchange.rx_done()?;
            send_bdx_status(
                &mut exchange,
                BdxStatusErrorCode::TransferFailedUnknownError,
            )
            .await
        })
        .await
    }
}

/// `BdxReader::read` must surface an error when the sender aborts mid-stream
/// (after a valid block has already been delivered).
#[test]
fn test_bdx_read_aborted_mid_stream() {
    init_env_logger();

    let runner = new_default_runner();

    futures_lite::future::block_on(async {
        select(runner.run_responder(AbortMidStreamHandler), async {
            let exchange = runner.initiate_exchange().await?;
            let mut reader = exchange.download(FILE_DESIGNATOR, None, BLOCK_SIZE).await?;

            with_timeout(async {
                let mut buf = [0u8; 64];

                // The first block arrives intact.
                let n = reader.read(&mut buf).await?;
                assert_eq!(&buf[..n], b"abcd");

                // The next read acknowledges block 0, then hits the abort. The transfer
                // is over then.
                let aborted = BdxErrorCode::Status(BdxStatusErrorCode::TransferFailedUnknownError);
                for _ in 0..2 {
                    assert_eq!(reader.read(&mut buf).await.unwrap_err().code(), aborted);
                }
                assert_eq!(
                    reader
                        .abort(BdxStatusErrorCode::LengthTooLarge)
                        .await
                        .code(),
                    aborted
                );

                Ok::<_, Error>(())
            })
            .await
        })
        .coalesce()
        .await
        .unwrap();
    });
}

// ---- What the peer is told when a transfer ends early ----

/// Send `payload` as it is.
async fn send_raw(
    exchange: &mut Exchange<'_>,
    meta: MessageMeta,
    payload: &[u8],
) -> Result<(), Error> {
    exchange
        .send_with(|_, wb| {
            wb.append(payload)?;
            Ok(Some(meta))
        })
        .await
}

/// Receive the code of the BDX status that the peer ends the transfer with.
async fn recv_bdx_status(exchange: &mut Exchange<'_>) -> Result<u16, Error> {
    exchange.recv_fetch().await?;

    let rx = exchange.rx()?;
    assert_eq!(rx.meta(), ScOpCode::StatusReport.meta());

    let mut rb = ReadBuf::new(rx.payload());
    let report = StatusReport::read(&mut rb)?;
    assert_eq!(report.proto_id, bdx::PROTO_ID_BDX as u32);

    let status = report.proto_code;
    exchange.rx_done()?;
    exchange.acknowledge().await?;

    Ok(status)
}

/// The messages that end a transfer whatever its state, and what the peer is told.
fn wrong_messages() -> [(MessageMeta, BdxStatusErrorCode); 3] {
    [
        // A BDX message that is never valid after the negotiation
        (
            bdx::OpCode::SendInit.meta(),
            BdxStatusErrorCode::UnexpectedMessage,
        ),
        // An unknown BDX opcode
        (
            MessageMeta::new(bdx::PROTO_ID_BDX, 0x7f, true),
            BdxStatusErrorCode::UnexpectedMessage,
        ),
        // Another protocol
        (
            MessageMeta::new(0x99, 0x01, true),
            BdxStatusErrorCode::UnexpectedMessage,
        ),
    ]
}

/// The responder tells the peer why it ends a transfer: at the negotiation, and while
/// it waits for a `BlockQuery`.
#[test]
fn test_bdx_responder_answers_wrong_messages() {
    init_env_logger();

    let runner = new_default_runner();
    let bdx = Bdx::new(ImageServer {
        image: image_of(2500),
    });

    futures_lite::future::block_on(async {
        select(runner.run_responder(bdx), async {
            let mut exchange = runner.initiate_exchange().await?;
            send_raw(&mut exchange, bdx::OpCode::ReceiveInit.meta(), &[0x20]).await?;
            assert_eq!(
                with_timeout(recv_bdx_status(&mut exchange)).await?,
                BdxStatusErrorCode::BadMessageContents as u16
            );

            let malformed = (
                bdx::OpCode::BlockQuery.meta(),
                BdxStatusErrorCode::BadMessageContents,
            );

            for (meta, status) in wrong_messages().into_iter().chain([malformed]) {
                let mut exchange = runner.initiate_exchange().await?;
                exchange
                    .send_with(|_, wb| {
                        bdx::TransferInit {
                            transfer_control: bdx::TransferControl {
                                version: bdx::BDX_VERSION,
                                receiver_drive: true,
                                ..Default::default()
                            },
                            range_control: bdx::RangeControl::default(),
                            max_block_size: 256,
                            start_offset: 0,
                            length: 0,
                            file_designator: SERVE_FD,
                            metadata: &[],
                        }
                        .write(wb)?;
                        Ok::<_, Error>(Some(bdx::OpCode::ReceiveInit.into()))
                    })
                    .await?;

                with_timeout(exchange.recv_fetch()).await?;
                assert_eq!(exchange.rx()?.meta(), bdx::OpCode::ReceiveAccept.meta());

                send_raw(&mut exchange, meta, &[1, 2]).await?;
                assert_eq!(
                    with_timeout(recv_bdx_status(&mut exchange)).await?,
                    status as u16,
                    "{meta:?}"
                );
            }

            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}

/// A responder that answers a `ReceiveInit` with a wrong message, or - if `accept` is
/// set - a `BlockQuery`, and keeps the status it gets for that.
struct WrongMessageHandler {
    accept: bool,
    meta: MessageMeta,
    status: AtomicUsize,
}

impl ExchangeHandler for WrongMessageHandler {
    async fn handle(&self, mut exchange: Exchange<'_>) -> Result<(), TransportError> {
        serve::<Error>(async {
            exchange.recv_fetch().await?;

            if self.accept {
                // `ReceiveAccept`: receiver drive, no range control, blocks of 256 bytes
                let accept = bdx::OpCode::ReceiveAccept.meta();
                send_raw(&mut exchange, accept, &[0x20, 0, 0, 1]).await?;

                exchange.recv_fetch().await?;
                assert_eq!(exchange.rx()?.meta(), bdx::OpCode::BlockQuery.meta());
            }

            send_raw(&mut exchange, self.meta, &[1, 2]).await?;

            let status = recv_bdx_status(&mut exchange).await?;
            self.status.store(status as usize, Ordering::Relaxed);

            Ok(())
        })
        .await
    }
}

/// The initiator tells the peer why it ends a transfer: at the negotiation, and while
/// it waits for a `Block`.
#[test]
fn test_bdx_initiator_answers_wrong_messages() {
    init_env_logger();

    for accept in [false, true] {
        let malformed = if accept {
            bdx::OpCode::Block
        } else {
            bdx::OpCode::ReceiveAccept
        };

        for (meta, status) in wrong_messages()
            .into_iter()
            .chain([(malformed.meta(), BdxStatusErrorCode::BadMessageContents)])
        {
            let runner = new_default_runner();
            let handler = WrongMessageHandler {
                accept,
                meta,
                status: AtomicUsize::new(0),
            };

            futures_lite::future::block_on(async {
                select(runner.run_responder(&handler), async {
                    let exchange = runner.initiate_exchange().await?;

                    let result = with_timeout(async {
                        let mut reader =
                            exchange.download(FILE_DESIGNATOR, None, BLOCK_SIZE).await?;
                        read_all(&mut reader).await
                    })
                    .await;
                    assert_eq!(
                        result.unwrap_err().code(),
                        BdxErrorCode::Aborted(status),
                        "{meta:?}"
                    );

                    with_timeout(async {
                        while handler.status.load(Ordering::Relaxed) == 0 {
                            Timer::after(Duration::from_millis(10)).await;
                        }
                    })
                    .await;

                    Ok::<_, Error>(())
                })
                .coalesce()
                .await
                .unwrap();
            });

            assert_eq!(
                handler.status.load(Ordering::Relaxed),
                status as usize,
                "{meta:?}"
            );
        }
    }
}

/// An image that cannot be read past its first 1500 bytes.
struct BrokenImage;

impl OtaImages for BrokenImage {
    async fn size(&self, _file_designator: &[u8]) -> Option<u64> {
        Some(5000)
    }

    async fn read(
        &self,
        _file_designator: &[u8],
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, OtaError> {
        let n = buf.len().min(1500_usize.saturating_sub(offset as usize));
        if n == 0 {
            return Err(OtaErrorCode::Read.into());
        }

        buf[..n].fill(0);

        Ok(n)
    }
}

/// The peer is told when the OTA image can no longer be read.
#[test]
fn test_bdx_ota_image_cannot_be_read() {
    init_env_logger();

    let runner = new_default_runner();
    let buffers = PooledBuffers::<bdx::BdxBuffer, 1>::new();
    let bdx = Bdx::new(OtaBdxHandler::new(&buffers, BrokenImage));

    futures_lite::future::block_on(async {
        select(runner.run_responder(bdx), async {
            let exchange = runner.initiate_exchange().await?;
            let mut reader = exchange.download(FILE_DESIGNATOR, None, BLOCK_SIZE).await?;

            assert_eq!(
                with_timeout(read_all(&mut reader))
                    .await
                    .unwrap_err()
                    .code(),
                BdxErrorCode::Status(BdxStatusErrorCode::TransferFailedUnknownError)
            );

            Ok::<_, Error>(())
        })
        .coalesce()
        .await
        .unwrap();
    });
}
