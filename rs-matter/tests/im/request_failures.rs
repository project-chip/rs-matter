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

//! What the peer is told when a whole request fails, rather than one of its paths.

use core::cell::Cell;
use core::future::Future;
use core::num::NonZeroU8;

use rs_matter::crypto::{test_only_crypto, Crypto};
use rs_matter::dm::clusters::acl::{self, ClusterHandler as _};
use rs_matter::dm::{
    Access, AsyncHandler, Attribute, Cluster, Command, DmError, DmErrorCode, Endpoint,
    InvokeContext, InvokeReply, MatchContext, Node, Quality, ReadContext, ReadReply, Reply,
    WriteContext,
};
use rs_matter::error::Error;
use rs_matter::im::{
    ImStatusCode, ImStatusErrorCode, InteractionModelState, OpCode, StatusResp,
    PROTO_ID_INTERACTION_MODEL,
};
use rs_matter::persist::DummyKvBlobStore;
use rs_matter::tlv::{FromTLV, TLVElement, TLVTag, TLVWrite, TlvError};
use rs_matter::transport::exchange::{Exchange, MessageMeta};
use rs_matter::transport::network::Address;
use rs_matter::transport::session::{ReservedSession, SessionMode};
use rs_matter::transport::MAX_TX_UDP_PAYLOAD_SIZE;
use rs_matter::utils::futures::{block_on, select, Either};
use rs_matter::utils::storage::WriteBuf;
use rs_matter::utils::timers::{Duration, Timer};

use crate::common::e2e::{new_default_runner, E2eRunner};
use crate::common::{init_env_logger, run_device_controller};

const CLUSTER_ID: u32 = 0xABCD;

/// As long as the test wants
const BLOB: u32 = 0;
const NUMBER: u32 = 1;
/// A list of octet strings, which does not fit in one message
const LIST: u32 = 2;

/// Responds with as many bytes as its argument says
const ECHO: u32 = 0;
const ECHO_RESPONSE: u32 = 1;

const LIST_LEN: u16 = 6;
const LIST_ITEM: &[u8] = &[7; 400];

const NODE: Node<'static> = Node {
    endpoints: &[Endpoint::new(
        0,
        &[],
        &[Cluster::new(
            CLUSTER_ID,
            1,
            0,
            &[
                Attribute::new(BLOB, Access::RV, Quality::NONE),
                Attribute::new(NUMBER, Access::RWVA, Quality::NONE),
                Attribute::new(LIST, Access::RV, Quality::A),
            ],
            &[Command::new(ECHO, Some(ECHO_RESPONSE), Access::WO)],
            &[],
            |_, _, _| true,
            |_, _, _| true,
            |_, _, _| true,
        )],
    )],
};

/// Serves [`NODE`].
#[derive(Default)]
struct TestHandler {
    blob_len: Cell<usize>,
    /// The item of the list which fails, and how
    list_error: Cell<Option<(u16, DmErrorCode)>>,
    written: Cell<usize>,
    invoked: Cell<usize>,
}

impl AsyncHandler for TestHandler {
    async fn read(&self, ctx: impl ReadContext, reply: impl ReadReply) -> Result<(), DmError> {
        let attr = ctx.attr();

        let Some(mut writer) = reply.with_dataver(1)? else {
            return Ok(());
        };

        let tag = writer.tag();

        {
            let mut tw = writer.writer();

            match attr.attr_id {
                BLOB => tw.str(tag, &[7; 4096][..self.blob_len.get()])?,
                NUMBER => tw.u16(tag, 5)?,
                LIST => match attr.list_index.clone().map(|index| index.into_option()) {
                    // The whole list
                    None => {
                        tw.start_array(tag)?;
                        for _ in 0..LIST_LEN {
                            tw.str(&TLVTag::Anonymous, LIST_ITEM)?;
                        }
                        tw.end_container()?;
                    }
                    // The list without its items
                    Some(None) => {
                        tw.start_array(tag)?;
                        tw.end_container()?;
                    }
                    Some(Some(index)) => {
                        if let Some((_, code)) =
                            self.list_error.get().filter(|(at, _)| *at == index)
                        {
                            return Err(code.into());
                        }

                        if index >= LIST_LEN {
                            return Err(ImStatusErrorCode::ConstraintError.into());
                        }

                        tw.str(tag, LIST_ITEM)?;
                    }
                },
                _ => return Err(ImStatusErrorCode::UnsupportedAttribute.into()),
            }
        }

        Ok(writer.complete()?)
    }

    async fn write(&self, _ctx: impl WriteContext) -> Result<(), DmError> {
        self.written.set(self.written.get() + 1);

        Ok(())
    }

    async fn invoke(
        &self,
        ctx: impl InvokeContext,
        reply: impl InvokeReply,
    ) -> Result<(), DmError> {
        self.invoked.set(self.invoked.get() + 1);

        let len = ctx.data().u16()? as usize;

        let mut writer = reply.with_command(ECHO_RESPONSE)?;
        let tag = writer.tag();
        writer.writer().str(tag, &[7; 4096][..len])?;

        Ok(writer.complete()?)
    }

    fn bump_dataver(&self, _ctx: impl MatchContext) {}
}

/// Run `test` against a node that serves [`NODE`] with `handler`.
fn run<C: Crypto>(
    im: &E2eRunner<C>,
    handler: &TestHandler,
    test: impl Future<Output = Result<(), Error>>,
) {
    init_env_logger();

    finish(run_device_controller(im.run((NODE, handler)), async {
        im.add_default_acl();

        test.await
    }));
}

fn finish(test: impl Future<Output = Result<(), Error>>) {
    match block_on(select(test, Timer::after(Duration::from_secs(20)))) {
        Either::First(result) => result.unwrap(),
        Either::Second(()) => panic!("Timed out"),
    }
}

type Payload = fn(&mut WriteBuf<'_>) -> Result<(), TlvError>;

/// Send a message with this payload.
async fn send(
    exchange: &mut Exchange<'_>,
    opcode: u8,
    payload: impl Fn(&mut WriteBuf<'_>) -> Result<(), TlvError>,
) -> Result<(), Error> {
    exchange
        .send_with(|_, wb| {
            payload(wb)?;

            Ok::<_, Error>(Some(MessageMeta::new(
                PROTO_ID_INTERACTION_MODEL,
                opcode,
                true,
            )))
        })
        .await
}

/// Receive a message with this opcode.
async fn expect(exchange: &mut Exchange<'_>, opcode: OpCode) -> Result<Vec<u8>, Error> {
    let rx = exchange.recv().await?;
    assert_eq!(rx.meta().opcode::<OpCode>()?, opcode);

    Ok(rx.payload().to_vec())
}

/// Receive a status response which ends the interaction.
async fn expect_error(exchange: &mut Exchange<'_>) -> Result<ImStatusErrorCode, Error> {
    let payload = expect(exchange, OpCode::StatusResponse).await?;
    exchange.acknowledge().await?;

    Ok(error(
        StatusResp::from_tlv(&TLVElement::new(&payload))?.status,
    ))
}

fn error(status: ImStatusCode) -> ImStatusErrorCode {
    match status {
        ImStatusCode::Error(code) => code,
        ImStatusCode::Success => panic!("Unexpected success"),
    }
}

async fn send_status(exchange: &mut Exchange<'_>, status: ImStatusCode) -> Result<(), Error> {
    send(exchange, OpCode::StatusResponse as u8, |wb| {
        StatusResp::write(wb, status)
    })
    .await
}

/// Write a message with these contents.
fn message(
    wb: &mut WriteBuf<'_>,
    contents: impl Fn(&mut WriteBuf<'_>) -> Result<(), TlvError>,
) -> Result<(), TlvError> {
    wb.start_struct(&TLVTag::Anonymous)?;
    contents(wb)?;
    wb.u8(&TLVTag::Context(0xff), 13)?;
    wb.end_container()
}

/// Write the path of an attribute (`element` = 4) or of a command (`element` = 2) of [`NODE`].
fn path(wb: &mut WriteBuf<'_>, tag: &TLVTag, element: u8, id: u32) -> Result<(), TlvError> {
    wb.start_list(tag)?;
    wb.u16(&TLVTag::Context(element - 2), 0)?;
    wb.u32(&TLVTag::Context(element - 1), CLUSTER_ID)?;
    wb.u32(&TLVTag::Context(element), id)?;
    wb.end_container()
}

/// A read request for these attributes.
fn read_request(wb: &mut WriteBuf<'_>, attrs: &[u32]) -> Result<(), TlvError> {
    message(wb, |wb| {
        attr_requests(wb, 0, attrs)?;
        wb.bool(&TLVTag::Context(3), false)
    })
}

/// A subscribe request for these attributes.
fn subscribe_request(wb: &mut WriteBuf<'_>, attrs: &[u32]) -> Result<(), TlvError> {
    message(wb, |wb| {
        wb.bool(&TLVTag::Context(0), true)?;
        wb.u16(&TLVTag::Context(1), 0)?;
        wb.u16(&TLVTag::Context(2), 60)?;
        attr_requests(wb, 3, attrs)?;
        wb.bool(&TLVTag::Context(7), false)
    })
}

fn attr_requests(wb: &mut WriteBuf<'_>, tag: u8, attrs: &[u32]) -> Result<(), TlvError> {
    wb.start_array(&TLVTag::Context(tag))?;
    for attr in attrs {
        path(wb, &TLVTag::Anonymous, 4, *attr)?;
    }
    wb.end_container()
}

/// A write request for [`NUMBER`].
fn write_request(wb: &mut WriteBuf<'_>, timed: bool, more_chunks: bool) -> Result<(), TlvError> {
    message(wb, |wb| {
        wb.bool(&TLVTag::Context(1), timed)?;
        wb.start_array(&TLVTag::Context(2))?;
        number_data(wb)?;
        wb.end_container()?;
        wb.bool(&TLVTag::Context(3), more_chunks)
    })
}

/// The data to write to [`NUMBER`].
fn number_data(wb: &mut WriteBuf<'_>) -> Result<(), TlvError> {
    wb.start_struct(&TLVTag::Anonymous)?;
    path(wb, &TLVTag::Context(1), 4, NUMBER)?;
    wb.u16(&TLVTag::Context(2), 5)?;
    wb.end_container()
}

/// An invoke request with one [`ECHO`] per length.
fn invoke_request(wb: &mut WriteBuf<'_>, lengths: &[u16]) -> Result<(), TlvError> {
    message(wb, |wb| {
        wb.bool(&TLVTag::Context(0), false)?;
        wb.bool(&TLVTag::Context(1), false)?;
        wb.start_array(&TLVTag::Context(2))?;
        for length in lengths {
            wb.start_struct(&TLVTag::Anonymous)?;
            path(wb, &TLVTag::Context(0), 2, ECHO)?;
            wb.u16(&TLVTag::Context(1), *length)?;
            wb.end_container()?;
        }
        wb.end_container()
    })
}

/// What the data reports of a message say: `Ok` for data, or else the status.
fn reports(payload: &[u8]) -> Vec<Result<(), ImStatusErrorCode>> {
    let report = rs_matter::im::encoding::ReportDataResp::from_tlv(&TLVElement::new(payload));

    report
        .unwrap()
        .attr_reports
        .into_iter()
        .flatten()
        .map(|resp| match resp.unwrap() {
            rs_matter::im::AttrResp::Data(_) => Ok(()),
            rs_matter::im::AttrResp::Status(status) => Err(error(status.status.status)),
        })
        .collect()
}

fn more_chunks(payload: &[u8]) -> bool {
    rs_matter::im::encoding::ReportDataResp::from_tlv(&TLVElement::new(payload))
        .unwrap()
        .more_chunks
        .unwrap_or(false)
}

/// A request that cannot be decoded is rejected, and nothing of it is processed.
#[test]
fn undecodable_requests() {
    const REQUESTS: &[(&str, OpCode, Payload)] = &[
        ("Nothing", OpCode::ReadRequest, |_| Ok(())),
        ("Not a struct", OpCode::ReadRequest, |wb| {
            wb.u8(&TLVTag::Anonymous, 1)
        }),
        ("Read without FabricFiltered", OpCode::ReadRequest, |wb| {
            message(wb, |wb| attr_requests(wb, 0, &[NUMBER]))
        }),
        ("Attribute path", OpCode::ReadRequest, |wb| {
            message(wb, |wb| {
                wb.start_array(&TLVTag::Context(0))?;
                path(wb, &TLVTag::Anonymous, 4, NUMBER)?;
                wb.u8(&TLVTag::Anonymous, 1)?;
                wb.end_container()?;
                wb.bool(&TLVTag::Context(3), false)
            })
        }),
        ("Event path", OpCode::ReadRequest, |wb| {
            message(wb, |wb| {
                attr_requests(wb, 0, &[NUMBER])?;
                wb.start_array(&TLVTag::Context(1))?;
                wb.u8(&TLVTag::Anonymous, 1)?;
                wb.end_container()?;
                wb.bool(&TLVTag::Context(3), false)
            })
        }),
        ("Event filter", OpCode::ReadRequest, |wb| {
            message(wb, |wb| {
                attr_requests(wb, 0, &[NUMBER])?;
                wb.start_array(&TLVTag::Context(2))?;
                wb.u8(&TLVTag::Anonymous, 1)?;
                wb.end_container()?;
                wb.bool(&TLVTag::Context(3), false)
            })
        }),
        ("Data version filter", OpCode::ReadRequest, |wb| {
            message(wb, |wb| {
                attr_requests(wb, 0, &[NUMBER])?;
                wb.bool(&TLVTag::Context(3), false)?;
                wb.start_array(&TLVTag::Context(4))?;
                wb.u8(&TLVTag::Anonymous, 1)?;
                wb.end_container()
            })
        }),
        (
            "Subscribe without MaxInterval",
            OpCode::SubscribeRequest,
            |wb| {
                message(wb, |wb| {
                    wb.bool(&TLVTag::Context(0), true)?;
                    wb.u16(&TLVTag::Context(1), 0)?;
                    attr_requests(wb, 3, &[NUMBER])?;
                    wb.bool(&TLVTag::Context(7), false)
                })
            },
        ),
        ("TimedRequest of a write", OpCode::WriteRequest, |wb| {
            message(wb, |wb| {
                wb.u8(&TLVTag::Context(1), 1)?;
                wb.start_array(&TLVTag::Context(2))?;
                wb.end_container()
            })
        }),
        ("SuppressResponse of a write", OpCode::WriteRequest, |wb| {
            message(wb, |wb| {
                wb.u8(&TLVTag::Context(0), 1)?;
                wb.bool(&TLVTag::Context(1), false)?;
                wb.start_array(&TLVTag::Context(2))?;
                number_data(wb)?;
                wb.end_container()
            })
        }),
        (
            "MoreChunkedMessages of a write",
            OpCode::WriteRequest,
            |wb| {
                message(wb, |wb| {
                    wb.bool(&TLVTag::Context(1), false)?;
                    wb.start_array(&TLVTag::Context(2))?;
                    number_data(wb)?;
                    wb.end_container()?;
                    wb.u8(&TLVTag::Context(3), 1)
                })
            },
        ),
        ("Second attribute of a write", OpCode::WriteRequest, |wb| {
            message(wb, |wb| {
                wb.bool(&TLVTag::Context(1), false)?;
                wb.start_array(&TLVTag::Context(2))?;
                number_data(wb)?;
                wb.u8(&TLVTag::Anonymous, 1)?;
                wb.end_container()
            })
        }),
        (
            "SuppressResponse of an invoke",
            OpCode::InvokeRequest,
            |wb| {
                message(wb, |wb| {
                    wb.u8(&TLVTag::Context(0), 1)?;
                    wb.bool(&TLVTag::Context(1), false)?;
                    wb.start_array(&TLVTag::Context(2))?;
                    wb.start_struct(&TLVTag::Anonymous)?;
                    path(wb, &TLVTag::Context(0), 2, ECHO)?;
                    wb.u16(&TLVTag::Context(1), 1)?;
                    wb.end_container()?;
                    wb.end_container()
                })
            },
        ),
        ("Invoke without paths", OpCode::InvokeRequest, |wb| {
            message(wb, |wb| {
                wb.bool(&TLVTag::Context(0), false)?;
                wb.bool(&TLVTag::Context(1), false)?;
                wb.start_array(&TLVTag::Context(2))?;
                wb.start_struct(&TLVTag::Anonymous)?;
                wb.end_container()?;
                wb.end_container()
            })
        }),
        ("Timed without Timeout", OpCode::TimedRequest, |wb| {
            message(wb, |_| Ok(()))
        }),
        ("Report", OpCode::ReportData, |wb| {
            wb.u8(&TLVTag::Anonymous, 1)
        }),
    ];

    let im = new_default_runner();
    let handler = TestHandler::default();

    run(&im, &handler, async {
        for (what, opcode, payload) in REQUESTS {
            let mut exchange = im.initiate_exchange().await?;
            send(&mut exchange, *opcode as u8, payload).await?;

            assert_eq!(
                expect_error(&mut exchange).await?,
                ImStatusErrorCode::InvalidAction,
                "{what}"
            );
        }

        Ok(())
    });

    assert_eq!(handler.written.get(), 0);
    assert_eq!(handler.invoked.get(), 0);
}

/// Messages which do not start an interaction, or which do not continue the one under way.
#[test]
fn unexpected_messages() {
    let im = new_default_runner();
    let handler = TestHandler::default();

    run(&im, &handler, async {
        // To start an exchange
        for opcode in [
            0x42,
            OpCode::StatusResponse as u8,
            OpCode::SubscribeResponse as u8,
            OpCode::WriteResponse as u8,
            OpCode::InvokeResponse as u8,
        ] {
            let mut exchange = im.initiate_exchange().await?;
            send(&mut exchange, opcode, |wb| {
                StatusResp::write(wb, ImStatusCode::Success)
            })
            .await?;

            assert_eq!(
                expect_error(&mut exchange).await?,
                ImStatusErrorCode::InvalidAction,
                "{opcode}"
            );
        }

        // After a timed request
        for (opcode, payload) in [
            (
                OpCode::ReadRequest,
                (|wb| read_request(wb, &[NUMBER])) as Payload,
            ),
            (OpCode::SubscribeRequest, |wb| {
                subscribe_request(wb, &[NUMBER])
            }),
            (OpCode::TimedRequest, |wb| {
                message(wb, |wb| wb.u16(&TLVTag::Context(0), 5000))
            }),
        ] {
            let mut exchange = im.initiate_exchange().await?;
            send(&mut exchange, OpCode::TimedRequest as u8, |wb| {
                message(wb, |wb| wb.u16(&TLVTag::Context(0), 5000))
            })
            .await?;
            let timed = expect(&mut exchange, OpCode::StatusResponse).await?;
            assert_eq!(
                StatusResp::from_tlv(&TLVElement::new(&timed))?.status,
                ImStatusCode::Success
            );

            send(&mut exchange, opcode as u8, payload).await?;

            assert_eq!(
                expect_error(&mut exchange).await?,
                ImStatusErrorCode::InvalidAction,
                "{opcode:?}"
            );
        }

        // Instead of the next chunk of a write
        let mut exchange = im.initiate_exchange().await?;
        send(&mut exchange, OpCode::WriteRequest as u8, |wb| {
            write_request(wb, false, true)
        })
        .await?;
        expect(&mut exchange, OpCode::WriteResponse).await?;
        assert_eq!(handler.written.get(), 1);
        send(&mut exchange, OpCode::ReadRequest as u8, |wb| {
            read_request(wb, &[NUMBER])
        })
        .await?;
        assert_eq!(
            expect_error(&mut exchange).await?,
            ImStatusErrorCode::InvalidAction
        );

        Ok(())
    });
}

/// A peer that answers a report with something else than a status.
#[test]
fn report_answered_with_something_else() {
    let im = new_default_runner();
    let handler = TestHandler::default();

    run(&im, &handler, async {
        // The list takes several messages
        let mut exchange = im.initiate_exchange().await?;
        send(&mut exchange, OpCode::ReadRequest as u8, |wb| {
            read_request(wb, &[LIST])
        })
        .await?;
        assert!(more_chunks(
            &expect(&mut exchange, OpCode::ReportData).await?
        ));
        send(&mut exchange, OpCode::ReadRequest as u8, |wb| {
            read_request(wb, &[NUMBER])
        })
        .await?;
        assert_eq!(
            expect_error(&mut exchange).await?,
            ImStatusErrorCode::InvalidAction
        );

        // The priming report of a subscription
        let mut exchange = im.initiate_exchange().await?;
        send(&mut exchange, OpCode::SubscribeRequest as u8, |wb| {
            subscribe_request(wb, &[NUMBER])
        })
        .await?;
        expect(&mut exchange, OpCode::ReportData).await?;
        send(&mut exchange, OpCode::ReadRequest as u8, |wb| {
            read_request(wb, &[NUMBER])
        })
        .await?;
        assert_eq!(
            expect_error(&mut exchange).await?,
            ImStatusErrorCode::InvalidAction
        );

        // Nothing is left of the subscription
        Timer::after(Duration::from_millis(100)).await;
        assert_eq!(
            im.state
                .subscriptions()
                .load_stats(None)
                .current_subscriptions,
            0
        );

        Ok(())
    });
}

/// An attribute which does not fit in a message of its own fails the read, after the others.
#[test]
fn attribute_larger_than_a_message() {
    let im = new_default_runner();
    let handler = TestHandler::default();
    handler.blob_len.set(2000);

    run(&im, &handler, async {
        let mut exchange = im.initiate_exchange().await?;
        send(&mut exchange, OpCode::ReadRequest as u8, |wb| {
            read_request(wb, &[NUMBER, BLOB])
        })
        .await?;

        let report = expect(&mut exchange, OpCode::ReportData).await?;
        assert_eq!(reports(&report), [Ok(())]);
        assert!(more_chunks(&report));
        send_status(&mut exchange, ImStatusCode::Success).await?;

        assert_eq!(
            expect_error(&mut exchange).await?,
            ImStatusErrorCode::Failure
        );

        Ok(())
    });
}

/// A response which does not fit fails its command, and not the others.
#[test]
fn response_larger_than_a_message() {
    let im = new_default_runner();
    let handler = TestHandler::default();

    run(&im, &handler, async {
        let mut exchange = im.initiate_exchange().await?;
        send(&mut exchange, OpCode::InvokeRequest as u8, |wb| {
            invoke_request(wb, &[2000])
        })
        .await?;

        let response = expect(&mut exchange, OpCode::InvokeResponse).await?;
        exchange.acknowledge().await?;

        let response = rs_matter::im::InvokeResp::from_tlv(&TLVElement::new(&response))?;
        let mut responses = response.invoke_responses.unwrap().iter();
        let rs_matter::im::CmdResp::Status(status) = responses.next().unwrap()? else {
            panic!("Unexpected data");
        };
        assert_eq!(error(status.status.status), ImStatusErrorCode::Failure);
        assert!(responses.next().is_none());

        Ok(())
    });
}

/// A list fails as a whole when one of its items does, instead of ending there.
#[test]
fn failing_list_item() {
    let im = new_default_runner();
    let handler = TestHandler::default();

    run(&im, &handler, async {
        for (error, expected) in [
            // The list without its items, then the items
            (None, vec![Ok(()); 1 + LIST_LEN as usize]),
            (
                Some((3, ImStatusErrorCode::Busy.into())),
                vec![Ok(()), Ok(()), Ok(()), Ok(()), Err(ImStatusErrorCode::Busy)],
            ),
            (
                Some((3, DmErrorCode::TlvCapacityExceeded)),
                vec![
                    Ok(()),
                    Ok(()),
                    Ok(()),
                    Ok(()),
                    Err(ImStatusErrorCode::Failure),
                ],
            ),
        ] {
            handler.list_error.set(error);

            assert_eq!(read_all(&im, &[LIST]).await?, Some(expected), "{error:?}");
        }

        Ok(())
    });
}

/// Read these attributes, and return what each of the reports says, or `None` if the read fails.
async fn read_all<C: Crypto>(
    im: &E2eRunner<C>,
    attrs: &[u32],
) -> Result<Option<Vec<Result<(), ImStatusErrorCode>>>, Error> {
    let mut exchange = im.initiate_exchange().await?;
    send(&mut exchange, OpCode::ReadRequest as u8, |wb| {
        read_request(wb, attrs)
    })
    .await?;

    let mut all = Vec::new();

    loop {
        exchange.recv_fetch().await?;
        if exchange.rx()?.meta().opcode::<OpCode>()? == OpCode::StatusResponse {
            assert_eq!(
                expect_error(&mut exchange).await?,
                ImStatusErrorCode::Failure
            );
            break Ok(None);
        }

        let report = expect(&mut exchange, OpCode::ReportData).await?;
        all.extend(reports(&report));

        if !more_chunks(&report) {
            exchange.acknowledge().await?;
            break Ok(Some(all));
        }

        send_status(&mut exchange, ImStatusCode::Success).await?;
    }
}

/// However much of a message the first attribute takes, all of them are reported.
#[test]
fn message_filled_to_the_last_byte() {
    let im = new_default_runner();
    let handler = TestHandler::default();

    run(&im, &handler, async {
        let mut fits = 0;

        // Up to the first length that does not fit in a message of its own
        for len in MAX_TX_UDP_PAYLOAD_SIZE - 90.. {
            handler.blob_len.set(len);

            let Some(reports) = read_all(&im, &[BLOB]).await? else {
                break;
            };

            assert_eq!(reports, [Ok(())], "{len}");
            assert_eq!(
                read_all(&im, &[BLOB, NUMBER]).await?,
                Some(vec![Ok(()), Ok(())]),
                "{len}"
            );

            fits += 1;
        }

        // From where both fit in one message
        assert!(fits > 20, "{fits}");

        Ok(())
    });
}

/// A session without a fabric cannot have subscriptions.
#[test]
fn subscribe_and_report_over_pase() {
    init_env_logger();

    let im = new_default_runner();
    let handler = TestHandler::default();

    let device = im.run_with_setup((NODE, &handler), &im.state, DummyKvBlobStore, false, || {
        for matter in [&im.matter, im.matter_client()] {
            matter.with_state(|state| state.sessions.remove_where(|_| true));

            let mut session = ReservedSession::reserve_now(matter.transport(), test_only_crypto())?;
            session.update(
                0,
                0,
                1,
                1,
                Address::Udp(([0, 0, 0, 0], 0).into()),
                SessionMode::Pase { fab_idx: 0 },
                None,
                None,
                None,
                None,
            )?;
            session.complete();
        }

        Ok(())
    });

    finish(run_device_controller(device, async {
        let client = im.matter_client();
        let session_id = client.with_state(|state| state.sessions.iter().next().unwrap().id());

        for (opcode, payload, expected) in [
            (
                OpCode::SubscribeRequest,
                (|wb| subscribe_request(wb, &[NUMBER])) as Payload,
                ImStatusErrorCode::UnsupportedAccess,
            ),
            (
                OpCode::ReportData,
                |wb| message(wb, |wb| wb.u32(&TLVTag::Context(0), 1)),
                ImStatusErrorCode::InvalidSubscription,
            ),
        ] {
            let mut exchange =
                Exchange::initiate_for_session(client.transport(), test_only_crypto(), session_id)?;
            send(&mut exchange, opcode as u8, payload).await?;

            assert_eq!(expect_error(&mut exchange).await?, expected, "{opcode:?}");
        }

        Ok(())
    }));
}

/// The change is made, so the write succeeds even if the event about it cannot be recorded.
#[test]
fn event_which_cannot_be_recorded() {
    init_env_logger();

    let im = new_default_runner();

    // Too small for an `AccessControlEntryChanged`
    let state: InteractionModelState<3, 32> = InteractionModelState::new();

    let handler = im.handler();

    let device = im.run_with(&handler, &state, DummyKvBlobStore, false);

    finish(run_device_controller(device, async {
        im.add_default_acl();

        let mut exchange = im.initiate_exchange().await?;
        send(&mut exchange, OpCode::WriteRequest as u8, |wb| {
            message(wb, |wb| {
                wb.bool(&TLVTag::Context(1), false)?;
                wb.start_array(&TLVTag::Context(2))?;
                wb.start_struct(&TLVTag::Anonymous)?;
                wb.start_list(&TLVTag::Context(1))?;
                wb.u16(&TLVTag::Context(2), 0)?;
                wb.u32(&TLVTag::Context(3), acl::AclHandler::CLUSTER.id)?;
                wb.u32(&TLVTag::Context(4), acl::AttributeId::Acl as u32)?;
                // Append to the list
                wb.null(&TLVTag::Context(5))?;
                wb.end_container()?;
                wb.start_struct(&TLVTag::Context(2))?;
                wb.u8(&TLVTag::Context(1), 1)?;
                wb.u8(&TLVTag::Context(2), 2)?;
                wb.null(&TLVTag::Context(3))?;
                wb.null(&TLVTag::Context(4))?;
                wb.end_container()?;
                wb.end_container()?;
                wb.end_container()
            })
        })
        .await?;

        let response = expect(&mut exchange, OpCode::WriteResponse).await?;
        exchange.acknowledge().await?;

        let response = rs_matter::im::WriteResp::from_tlv(&TLVElement::new(&response))?;
        let status = response.write_responses.iter().next().unwrap()?;
        assert_eq!(status.status.status, ImStatusCode::Success);

        im.matter.with_state(|state| {
            let fabric = state.fabrics.get(NonZeroU8::MIN).unwrap();
            assert_eq!(fabric.acl_iter().count(), 2);
        });

        Ok(())
    }));
}
