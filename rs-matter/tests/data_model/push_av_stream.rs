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

//! Tests for the status codes of the Push AV Stream Transport cluster handler.

use core::num::NonZeroU8;

use rs_matter::crypto::Crypto;
use rs_matter::dm::clusters::app::push_av_stream::{
    AllocatePushTransportRequest, CommandId, ContainerFormatEnum, IngestMethodsEnum,
    PushAvStreamConfig, PushAvStreamHandler, PushAvStreamHooks, StatusCodeEnum, SupportedFormat,
    TransportStatusEnum, TransportTriggerTypeEnum, TriggerActivationReasonEnum,
};
use rs_matter::dm::clusters::decl::globals::StreamUsageEnum;
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _, DescHandler};
use rs_matter::dm::devices::{DEV_TYPE_CAMERA, DEV_TYPE_ROOT_NODE};
use rs_matter::dm::{
    Async, ChainedHandler, DataModel, Dataver, DmError, EmptyHandler, Endpoint, FabricIndex, Node,
};
use rs_matter::error::Error;
use rs_matter::im::{CmdDataTag, CmdResp, ImClient, ImStatusCode, ImStatusErrorCode, Status};
use rs_matter::rtc::{TimeGranularity, TimeSource};
use rs_matter::tlv::{TLVTag, TLVWrite, TlvError};
use rs_matter::utils::futures::{block_on, select, Coalesce};

use crate::common::e2e::{new_default_tcp_runner, E2eRunner};
use crate::common::init_env_logger;

/// The endpoint of the camera.
const EP: u16 = 1;

/// The only TLS endpoint that the camera knows.
const TLS_ENDPOINT: u16 = 7;

type PushAv = PushAvStreamHandler<'static, Camera, 2>;

const NODE: Node<'static> = Node {
    endpoints: &[
        Endpoint::new(0, &[DEV_TYPE_ROOT_NODE], &[DescHandler::CLUSTER]),
        Endpoint::new(
            EP,
            &[DEV_TYPE_CAMERA],
            &[DescHandler::CLUSTER, PushAv::CLUSTER],
        ),
    ],
};

/// Checks the TLS endpoint, and accepts everything else.
struct Camera;

impl PushAvStreamHooks for Camera {
    async fn on_allocate(
        &self,
        _connection_id: u16,
        _fabric_index: FabricIndex,
        request: &AllocatePushTransportRequest<'_>,
    ) -> Result<(), DmError> {
        if request.transport_options()?.tls_endpoint_id()? != TLS_ENDPOINT {
            return Err(StatusCodeEnum::InvalidTLSEndpoint.into());
        }

        Ok(())
    }
}

fn data_model() -> impl DataModel {
    (
        NODE,
        ChainedHandler::new(
            |e, c| e == 0 && c == DescHandler::CLUSTER.id,
            Async(DescHandler::new(Dataver::new(1)).adapt()),
            ChainedHandler::new(
                |e, c| e == EP && c == DescHandler::CLUSTER.id,
                Async(desc::HandlerAdaptor(DescHandler::new(Dataver::new(2)))),
                ChainedHandler::new(
                    |e, c| e == EP && c == PushAv::CLUSTER.id,
                    PushAv::new(
                        Dataver::new(3),
                        EP,
                        PushAvStreamConfig {
                            supported_formats: &[SupportedFormat {
                                container_format: ContainerFormatEnum::CMAF,
                                ingest_method: IngestMethodsEnum::CMAFIngest,
                            }],
                        },
                        Camera,
                    )
                    .adapt(),
                    EmptyHandler,
                ),
            ),
        ),
    )
}

/// The transport options of a request.
#[derive(Debug, Clone, Copy)]
struct Options {
    tls_endpoint: u16,
    url: &'static str,
    trigger: TransportTriggerTypeEnum,
    zones: &'static [u16],
    /// As in revision 1 of the cluster
    video_id: Option<u16>,
    video: &'static [(&'static str, u16)],
    audio: &'static [(&'static str, u16)],
}

const OPTIONS: Options = Options {
    tls_endpoint: TLS_ENDPOINT,
    url: "https://ingest.example.com/user/",
    trigger: TransportTriggerTypeEnum::Command,
    zones: &[],
    video_id: None,
    video: &[("video", 1), ("small", 2)],
    audio: &[("audio", 1)],
};

impl Options {
    fn write<W: TLVWrite>(&self, tag: u8, mut tw: W) -> Result<(), TlvError> {
        tw.start_struct(&TLVTag::Context(tag))?;
        tw.u8(&TLVTag::Context(0), StreamUsageEnum::Recording as u8)?;
        if let Some(id) = self.video_id {
            tw.u16(&TLVTag::Context(1), id)?;
        }
        tw.u16(&TLVTag::Context(3), self.tls_endpoint)?;
        tw.utf8(&TLVTag::Context(4), self.url)?;

        tw.start_struct(&TLVTag::Context(5))?;
        tw.u8(&TLVTag::Context(0), self.trigger as u8)?;
        if !self.zones.is_empty() {
            tw.start_array(&TLVTag::Context(1))?;
            for zone in self.zones {
                tw.start_struct(&TLVTag::Anonymous)?;
                tw.u16(&TLVTag::Context(0), *zone)?;
                tw.end_container()?;
            }
            tw.end_container()?;
        }
        tw.end_container()?;

        tw.u8(&TLVTag::Context(6), IngestMethodsEnum::CMAFIngest as u8)?;
        tw.start_struct(&TLVTag::Context(7))?;
        tw.u8(&TLVTag::Context(0), ContainerFormatEnum::CMAF as u8)?;
        tw.end_container()?;

        for (tag, streams) in [(9, self.video), (10, self.audio)] {
            if !streams.is_empty() {
                tw.start_array(&TLVTag::Context(tag))?;
                for (name, id) in streams {
                    tw.start_struct(&TLVTag::Anonymous)?;
                    tw.utf8(&TLVTag::Context(0), name)?;
                    tw.u16(&TLVTag::Context(1), *id)?;
                    tw.end_container()?;
                }
                tw.end_container()?;
            }
        }

        tw.end_container()
    }
}

/// A request to the cluster.
#[derive(Debug, Clone, Copy)]
enum Request {
    Allocate(Options),
    Modify(u16, Options),
    SetStatus(u16, TransportStatusEnum),
    Trigger(u16, bool),
}

impl Request {
    /// Send the request, and return the status that it is answered with.
    async fn send(self, runner: &E2eRunner<impl Crypto>) -> Result<Status, Error> {
        let command = match self {
            Self::Allocate(_) => CommandId::AllocatePushTransport,
            Self::Modify(..) => CommandId::ModifyPushTransport,
            Self::SetStatus(..) => CommandId::SetTransportStatus,
            Self::Trigger(..) => CommandId::ManuallyTriggerTransport,
        };

        let chunk = runner
            .initiate_exchange()
            .await?
            .invoke_with(None, |b| {
                b.suppress_response(false)?
                    .timed_request(false)?
                    .invoke_requests()?
                    .push()?
                    .path(EP, PushAv::CLUSTER.id, command as u32)?
                    .data(|w| self.write(w))?
                    .end()?
                    .end()?
                    .end()
            })
            .await?;

        let status = match chunk
            .response()?
            .unwrap()
            .invoke_responses
            .unwrap()
            .iter()
            .next()
            .unwrap()?
        {
            CmdResp::Cmd(_) => ImStatusCode::Success.into(),
            CmdResp::Status(status) => status.status,
        };
        chunk.complete().await?;

        Ok(status)
    }

    fn write<W: TLVWrite>(&self, mut tw: W) -> Result<(), TlvError> {
        tw.start_struct(&TLVTag::Context(CmdDataTag::Data as u8))?;
        match self {
            Self::Allocate(options) => options.write(0, &mut tw)?,
            Self::Modify(id, options) => {
                tw.u16(&TLVTag::Context(0), *id)?;
                options.write(1, &mut tw)?;
            }
            Self::SetStatus(id, status) => {
                tw.u16(&TLVTag::Context(0), *id)?;
                tw.u8(&TLVTag::Context(1), *status as u8)?;
            }
            Self::Trigger(id, time_control) => {
                tw.u16(&TLVTag::Context(0), *id)?;
                tw.u8(
                    &TLVTag::Context(1),
                    TriggerActivationReasonEnum::UserInitiated as u8,
                )?;
                if *time_control {
                    tw.start_struct(&TLVTag::Context(2))?;
                    for tag in 0..4 {
                        tw.u16(&TLVTag::Context(tag), 5)?;
                    }
                    tw.end_container()?;
                }
            }
        }
        tw.end_container()
    }
}

/// The requests and the statuses that they are answered with, in this order.
async fn check(
    runner: &E2eRunner<impl Crypto>,
    requests: &[(Request, Status)],
) -> Result<(), Error> {
    for (request, status) in requests {
        assert_eq!(request.send(runner).await?, *status, "{request:?}");
    }

    Ok(())
}

#[test]
fn failures_have_the_status_of_the_cluster() {
    use Request::*;

    init_env_logger();

    let cluster = |status: StatusCodeEnum| {
        Status::new(
            ImStatusErrorCode::Failure.into(),
            NonZeroU8::new(status as u8),
        )
    };
    let success = Status::from(ImStatusCode::Success);

    let active = TransportStatusEnum::Active;
    let inactive = TransportStatusEnum::Inactive;

    // The commands need a session that carries large messages
    let runner = new_default_tcp_runner();
    runner.add_default_acl();

    let dm = data_model();

    block_on(
        select(runner.run(&dm), async {
            let invalid_time = cluster(StatusCodeEnum::InvalidTime);
            check(
                &runner,
                &[
                    (Allocate(OPTIONS), invalid_time),
                    (Modify(1, OPTIONS), invalid_time),
                    (SetStatus(1, active), invalid_time),
                    (SetStatus(1, inactive), ImStatusErrorCode::NotFound.into()),
                    (Trigger(1, true), invalid_time),
                ],
            )
            .await?;

            runner.matter.with_state(|state| {
                state.rtc.set_utc_time(
                    900_000_000_000_000,
                    TimeGranularity::Seconds,
                    TimeSource::Admin,
                    &(),
                )
            });

            for (options, status) in [
                (
                    Options {
                        url: "https://a/",
                        ..OPTIONS
                    },
                    ImStatusErrorCode::ConstraintError.into(),
                ),
                (
                    Options {
                        url: "http://ingest.example.com/",
                        ..OPTIONS
                    },
                    cluster(StatusCodeEnum::InvalidURL),
                ),
                (
                    Options {
                        zones: &[1, 2, 1],
                        ..OPTIONS
                    },
                    ImStatusErrorCode::AlreadyExists.into(),
                ),
                (
                    Options {
                        video: &[],
                        audio: &[],
                        ..OPTIONS
                    },
                    cluster(StatusCodeEnum::InvalidStream),
                ),
                (
                    Options {
                        video_id: Some(1),
                        ..OPTIONS
                    },
                    ImStatusErrorCode::InvalidCommand.into(),
                ),
                (
                    Options {
                        video: &[("video", 1), ("video", 2)],
                        ..OPTIONS
                    },
                    cluster(StatusCodeEnum::DuplicateStreamValues),
                ),
                (
                    Options {
                        audio: &[("audio", 1), ("other", 1)],
                        ..OPTIONS
                    },
                    cluster(StatusCodeEnum::DuplicateStreamValues),
                ),
                (
                    Options {
                        audio: &[("video", 3)],
                        ..OPTIONS
                    },
                    cluster(StatusCodeEnum::DuplicateStreamValues),
                ),
                // From the hook
                (
                    Options {
                        tls_endpoint: TLS_ENDPOINT + 1,
                        ..OPTIONS
                    },
                    cluster(StatusCodeEnum::InvalidTLSEndpoint),
                ),
            ] {
                check(&runner, &[(Allocate(options), status)]).await?;
            }

            let continuous = Options {
                trigger: TransportTriggerTypeEnum::Continuous,
                video_id: Some(1),
                video: &[],
                audio: &[],
                ..OPTIONS
            };
            let bad_url = Options {
                url: "https://ingest.example.com",
                ..OPTIONS
            };

            // The refusal of the hook took the ID 1
            check(
                &runner,
                &[
                    (Allocate(OPTIONS), success),
                    (Allocate(continuous), success),
                    (
                        Allocate(OPTIONS),
                        ImStatusErrorCode::ResourceExhausted.into(),
                    ),
                    (Modify(2, bad_url), cluster(StatusCodeEnum::InvalidURL)),
                    (Modify(2, OPTIONS), success),
                    (
                        Trigger(2, true),
                        cluster(StatusCodeEnum::InvalidTransportStatus),
                    ),
                    (SetStatus(2, active), success),
                    (
                        Trigger(2, false),
                        ImStatusErrorCode::DynamicConstraintError.into(),
                    ),
                    (Trigger(2, true), success),
                    (SetStatus(3, active), success),
                    (
                        Trigger(3, true),
                        cluster(StatusCodeEnum::InvalidTriggerType),
                    ),
                    (Trigger(9, true), ImStatusErrorCode::NotFound.into()),
                ],
            )
            .await
        })
        .coalesce(),
    )
    .unwrap();
}
