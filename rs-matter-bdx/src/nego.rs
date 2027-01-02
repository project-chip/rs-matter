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

//! Negotiation and framing helpers shared by the [`read`](super::read) and
//! [`write`](super::write) submodules: classifying incoming messages, sending
//! `*Init`/`*Accept`/`StatusReport` messages, and awaiting them. The parent
//! `bdx` module only declares this module; it does not use it directly.

use crate::transport::TransportErrorCode;

use super::*;

/// Map the meta + payload of a freshly received transfer message to a BDX opcode.
///
/// A Secure Channel `StatusReport` means that the peer ended the transfer. Anything
/// else is a protocol violation, which ends it too.
fn classify(meta: &MessageMeta, payload: &[u8]) -> Result<OpCode, BdxErrorCode> {
    const UNEXPECTED: BdxErrorCode = BdxErrorCode::Aborted(BdxStatusErrorCode::UnexpectedMessage);

    if meta.proto_id == PROTO_ID_BDX {
        return opcode(meta).ok_or(UNEXPECTED);
    }

    if meta.proto_id == sc::PROTO_ID_SECURE_CHANNEL
        && meta.proto_opcode == sc::OpCode::StatusReport as u8
    {
        // A `StatusReport` ends the transfer. Its message header is always
        // Secure-Channel framed (Matter Core spec, Appendix D.2); a BDX-level
        // abort additionally names the BDX protocol in the report *body* (per the
        // BDX spec).
        let status = match StatusReport::read(&mut ReadBuf::new(payload)) {
            Ok(report) if report.proto_id == PROTO_ID_BDX as u32 => {
                error!(
                    "BDX: peer aborted the transfer (BDX status 0x{:04x})",
                    report.proto_code
                );

                BdxStatusErrorCode::from_u16(report.proto_code)
            }
            Ok(report) => {
                error!(
                    "BDX: transfer ended by a non-BDX StatusReport (protocol 0x{:08x}, code 0x{:04x})",
                    report.proto_id, report.proto_code
                );

                None
            }
            Err(_) => {
                error!("BDX: peer aborted the transfer with a malformed StatusReport");

                None
            }
        };

        return Err(BdxErrorCode::Status(
            status.unwrap_or(BdxStatusErrorCode::Unknown),
        ));
    }

    Err(UNEXPECTED)
}

/// Receive the next message of the transfer and check it with `f`, which gets its
/// opcode and payload. The message stays held in the exchange RX buffer.
///
/// An error of `f` ends the transfer, see [`fail`].
pub(super) async fn recv_hold<F, T>(exchange: &mut Exchange<'_>, f: F) -> Result<T, BdxError>
where
    F: FnOnce(OpCode, &[u8]) -> Result<T, BdxErrorCode>,
{
    exchange.recv_fetch().await?;

    let result = {
        let rx = exchange.rx()?;

        classify(&rx.meta(), rx.payload()).and_then(|opcode| f(opcode, rx.payload()))
    };

    match result {
        Ok(value) => Ok(value),
        Err(code) => Err(fail(exchange, code).await),
    }
}

/// Check that the message is the one expected at this point of the transfer.
pub(super) fn expect(opcode: OpCode, expected: OpCode) -> Result<(), BdxErrorCode> {
    if opcode == expected {
        Ok(())
    } else {
        Err(BdxErrorCode::Aborted(BdxStatusErrorCode::UnexpectedMessage))
    }
}

/// The error for a message of the peer that is too short.
pub(super) fn malformed(_: BufferError) -> BdxErrorCode {
    BdxErrorCode::Aborted(BdxStatusErrorCode::BadMessageContents)
}

/// Send a message of the transfer, written by `f`.
pub(super) async fn send<F>(
    exchange: &mut Exchange<'_>,
    meta: impl Into<MessageMeta>,
    f: F,
) -> Result<(), BdxError>
where
    F: Fn(&mut WriteBuf) -> Result<(), BufferError>,
{
    let meta = meta.into();

    exchange
        .send_with(|_, wb| {
            // Only the message of this node can be too long here, so there is nothing to
            // tell the peer
            f(wb).map_err(|err| {
                err.convert(BdxErrorCode::Transport(TransportErrorCode::BufferTooSmall))
            })?;

            Ok(Some(meta))
        })
        .await
}

/// Send a BDX failure `StatusReport` (a Secure Channel `StatusReport` naming the
/// BDX protocol).
pub(super) async fn send_status_report(
    exchange: &mut Exchange<'_>,
    status: BdxStatusErrorCode,
) -> Result<(), BdxError> {
    send(exchange, sc::OpCode::StatusReport.meta(), |wb| {
        status.as_report().write(wb)
    })
    .await
}

/// End the transfer with an error, and return it.
///
/// The peer is told if this node is the one that ends the transfer (`Aborted`).
pub(super) async fn fail(exchange: &mut Exchange<'_>, code: BdxErrorCode) -> BdxError {
    if let BdxErrorCode::Aborted(status) = code {
        warn!("BDX: aborting the transfer ({:?})", status);

        // Sending releases a message that is still held
        if let Err(err) = send_status_report(exchange, status).await {
            return err;
        }
    }

    code.into()
}

/// Build the streaming `*Init` proposal (both drive modes, indefinite length).
/// `max_block_size` is the largest block this node is willing to handle.
/// `start_offset`, when non-zero, requests the transfer to begin at that byte
/// offset of the file (the responder may reject it with `StartOffsetNotSupported`).
pub(super) async fn send_init(
    exchange: &mut Exchange<'_>,
    opcode: OpCode,
    max_block_size: u16,
    start_offset: Option<u64>,
    file_designator: &[u8],
) -> Result<(), BdxError> {
    // Offset 0 is the implicit default, so it needs no range-control bit.
    let start_offset = start_offset.filter(|&o| o > 0);

    let init = TransferInit {
        transfer_control: TransferControl {
            version: BDX_VERSION,
            sender_drive: true,
            receiver_drive: true,
            async_mode: false,
        },
        range_control: RangeControl {
            def_len: false,
            start_offset: start_offset.is_some(),
            wide_range: start_offset.is_some_and(|o| o > u32::MAX as u64),
        },
        max_block_size,
        start_offset: start_offset.unwrap_or(0),
        length: 0,
        file_designator,
        metadata: &[],
    };

    send(exchange, opcode, |wb| init.write(wb)).await
}

/// Send a streaming `*Accept` selecting the transfer control + block size, and
/// (for a `ReceiveAccept`) advertising the definite `length` if known.
pub(super) async fn send_accept(
    exchange: &mut Exchange<'_>,
    receive: bool,
    transfer_control: TransferControl,
    max_block_size: u16,
    length: Option<u64>,
) -> Result<(), BdxError> {
    let accept = TransferAccept {
        receive,
        transfer_control,
        // Only a `ReceiveAccept` carries range control + length.
        range_control: RangeControl {
            def_len: receive && length.is_some(),
            start_offset: false,
            wide_range: length.is_some_and(|len| len > u32::MAX as u64),
        },
        max_block_size,
        length: length.unwrap_or(0),
        metadata: &[],
    };

    let opcode = if receive {
        OpCode::ReceiveAccept
    } else {
        OpCode::SendAccept
    };

    send(exchange, opcode, |wb| accept.write(wb)).await
}

/// Await the `*Accept` and return the negotiated transfer control, block size,
/// and definite length (if any).
pub(super) async fn recv_accept(
    exchange: &mut Exchange<'_>,
    receive: bool,
) -> Result<(TransferControl, u16, Option<u64>), BdxError> {
    let expected = if receive {
        OpCode::ReceiveAccept
    } else {
        OpCode::SendAccept
    };

    let accepted = recv_hold(exchange, |opcode, payload| {
        expect(opcode, expected)?;

        let accept = TransferAccept::parse(receive, payload).map_err(malformed)?;
        let tc = accept.transfer_control;

        if !tc.sender_drive && !tc.receiver_drive {
            return Err(BdxErrorCode::Aborted(
                BdxStatusErrorCode::TransferMethodNotSupported,
            ));
        }

        let length = (accept.range_control.def_len && accept.length > 0).then_some(accept.length);

        Ok((tc, accept.max_block_size, length))
    })
    .await?;

    exchange.rx_done()?;

    Ok(accepted)
}

/// Await the opening `*Init` and *keep it held* in the exchange RX buffer (so the
/// file designator can be borrowed via [`held_fd`]). Returns the proposed
/// transfer control, block size, definite length (if any) and start offset. The
/// caller is responsible for eventually releasing the held message (`rx_done`).
pub(super) async fn recv_init_hold(
    exchange: &mut Exchange<'_>,
    expected: OpCode,
) -> Result<(TransferControl, u16, Option<u64>, u64), BdxError> {
    recv_hold(exchange, |opcode, payload| {
        expect(opcode, expected)?;

        let init = TransferInit::parse(payload).map_err(malformed)?;
        let length = (init.range_control.def_len && init.length > 0).then_some(init.length);

        // `start_offset` is already 0 when the range-control bit is unset.
        Ok((
            init.transfer_control,
            init.max_block_size,
            length,
            init.start_offset,
        ))
    })
    .await
}

/// Borrow the file designator of the `*Init` currently held in the exchange RX
/// buffer (see [`recv_init_hold`]). Empty if nothing valid is held.
pub(super) fn held_fd<'x>(exchange: &'x Exchange<'_>) -> &'x [u8] {
    exchange
        .rx()
        .ok()
        .and_then(|rx| TransferInit::parse(rx.payload()).ok())
        .map(|init| init.file_designator)
        .unwrap_or(&[])
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn classify_maps_bdx_opcodes() {
        // BDX opcodes ignore the payload.
        assert_eq!(classify(&OpCode::Block.meta(), &[]).unwrap(), OpCode::Block);
        assert_eq!(
            classify(&OpCode::ReceiveInit.meta(), &[]).unwrap(),
            OpCode::ReceiveInit
        );
    }

    #[test]
    fn classify_rejects_status_report() {
        // A Secure Channel `StatusReport` means the peer aborted.
        let meta = MessageMeta::new(
            sc::PROTO_ID_SECURE_CHANNEL,
            sc::OpCode::StatusReport as u8,
            true,
        );

        let classify_report = |proto_id, proto_code| {
            let report = StatusReport {
                general_code: GeneralCode::Failure,
                proto_id,
                proto_code,
                proto_data: &[],
            };

            let mut buf = [0u8; 16];
            let mut wb = WriteBuf::new(&mut buf);
            report.write(&mut wb).unwrap();

            classify(&meta, wb.as_slice())
        };

        assert_eq!(
            classify_report(
                PROTO_ID_BDX as u32,
                BdxStatusErrorCode::ResponderBusy as u16
            ),
            Err(BdxErrorCode::Status(BdxStatusErrorCode::ResponderBusy))
        );

        // An unknown code, another protocol and a malformed body end the transfer too.
        for result in [
            classify_report(PROTO_ID_BDX as u32, 0x7777),
            classify_report(
                sc::PROTO_ID_SECURE_CHANNEL as u32,
                BdxStatusErrorCode::ResponderBusy as u16,
            ),
            classify(&meta, &[]),
        ] {
            assert_eq!(
                result,
                Err(BdxErrorCode::Status(BdxStatusErrorCode::Unknown))
            );
        }
    }

    #[test]
    fn classify_rejects_other_protocols() {
        assert_eq!(
            classify(&MessageMeta::new(0x99, 0x01, true), &[]),
            Err(BdxErrorCode::Aborted(BdxStatusErrorCode::UnexpectedMessage))
        );
    }

    #[test]
    fn classify_rejects_unknown_bdx_opcode() {
        assert_eq!(
            classify(&MessageMeta::new(PROTO_ID_BDX, 0x7f, true), &[]),
            Err(BdxErrorCode::Aborted(BdxStatusErrorCode::UnexpectedMessage))
        );
    }
}
