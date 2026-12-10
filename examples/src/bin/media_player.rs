/*
 *
 *    Copyright (c) 2025-2026 Project CHIP Authors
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

//! An example Matter accessory that implements a MediaPlayback device over Ethernet.
//! Demonstrates how to make use of the pre-generated media handlers `rs-matter` provides.
//!
//! Note that - unfortunately - the `ContentLauncher` (and `KeypadInput`) clusters
//! don't seem to be supported by the Google / Apple / Alexa controllers yet,
//! so launching videos - Chromecast style - would not work.

use core::cell::Cell;
use core::pin::pin;

use log::info;

use rand::Rng;
use rs_matter::crypto::{default_crypto, Crypto};
// Import the MediaPlayback, ContentLauncher and KeypadInput clusters from `rs-matter`.
//
// User needs to implement the `ClusterAsyncHandler` trait or the `ClusterHandler` trait
// so as to handle the requests from the controller.
use rs_matter::dm::clusters::app::level_control::LevelControlHooks;
use rs_matter::dm::clusters::app::on_off::{self, test::TestOnOffDeviceLogic, OnOffHooks};
use rs_matter::dm::clusters::decl::content_launcher::{
    self, ClusterAsyncHandler as _, LaunchContentRequest, LaunchURLRequest,
    LauncherResponseBuilder, SupportedProtocolsBitmap,
};
use rs_matter::dm::clusters::decl::keypad_input::{
    self, ClusterAsyncHandler as _, SendKeyRequest, SendKeyResponseBuilder,
};
use rs_matter::dm::clusters::decl::media_playback::{
    self, ActivateAudioTrackRequest, ActivateTextTrackRequest, ClusterAsyncHandler as _,
    FastForwardRequest, PlaybackResponseBuilder, PlaybackStateEnum, RewindRequest, SeekRequest,
    SkipBackwardRequest, SkipForwardRequest, StatusEnum,
};
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _};
use rs_matter::dm::devices::test::{DAC_PRIVKEY, TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::devices::DEV_TYPE_CASTING_VIDEO_PLAYER;
use rs_matter::dm::endpoints::ROOT_ENDPOINT_ID;
use rs_matter::dm::networks::SysNetifs;
use rs_matter::dm::{
    ArrayAttributeRead, Async, Cluster, DataModel, Dataver, EmptyHandler, Endpoint, InvokeContext,
    Node, ReadContext,
};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::persist::DirKvBlobStore;
use rs_matter::tlv::{TLVBuilderParent, Utf8StrArrayBuilder, Utf8StrBuilder};
use rs_matter::{clusters, devices, root_endpoint, with, Matter};

use rs_matter::dm::networks::eth::EthNetwork;
use rs_matter::stack::eth::PreexistingEthernet;
use rs_matter::stack::net::std::StdNetStack;
use rs_matter::stack::MatterStack;
use rs_matter::utils::init::InitMaybeUninit;

use static_cell::StaticCell;

#[path = "../common/mdns.rs"]
mod mdns;

/// The bump allocator size of the stack, in bytes.
///
/// If it is not enough, the stack panics while it starts. The futures of an
/// unoptimized build are much bigger than those of an optimized one.
const BUMP_SIZE: usize = 32 * 1024;

/// The stack is allocated statically to avoid program stack blowups.
static MATTER_STACK: StaticCell<MatterStack<BUMP_SIZE, EthNetwork>> = StaticCell::new();

fn main() -> Result<(), Error> {
    env_logger::init_from_env(
        env_logger::Env::default().filter_or(env_logger::DEFAULT_FILTER_ENV, "info"),
    );

    let stack = MATTER_STACK.uninit().init_with(MatterStack::init(
        &TEST_DEV_DET,
        TEST_DEV_COMM,
        &TEST_DEV_ATT,
    ));

    // Persistence
    let mut store = DirKvBlobStore::new_default();

    // Create the crypto instance
    let crypto = default_crypto(rand::rng(), DAC_PRIVKEY);

    let mut rand = crypto.rand()?;

    // Re-hydrate the persisted state. If the device is not commissioned yet, this also
    // prints the QR text and code to the console and enables basic commissioning.
    futures_lite::future::block_on(stack.startup(&crypto, &mut store))?;

    // Bind the KV access object (the KV scratch buffer lives in `Matter`).
    let kv = stack.kv(store);

    // Assemble our Data Model handler by composing the predefined Root Endpoint handler with our custom Speaker handler
    let on_off_handler = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        1,
        rs_matter::persist::VENDOR_KEYS_START + 0x10,
        TestOnOffDeviceLogic::new(false),
    );

    // Run the stack, which adds the operational network clusters of endpoint 0 by itself
    let matter = pin!(stack.run_eth(
        PreexistingEthernet::new(
            // The UDP sockets of the node
            StdNetStack::new(),
            // The network interfaces of the host
            SysNetifs,
            // No Ethernet diagnostics to report
            &(),
            mdns::create_mdns(),
        ),
        &crypto,
        data_model(stack.matter(), rand, &on_off_handler),
        kv,
        // No user task to run
        (),
    ));

    // Run with a simple `block_on`. Any local executor would do.
    futures_lite::future::block_on(matter)
}

/// The Node meta-data describing our Matter device.
const NODE: Node<'static> = Node {
    endpoints: &[
        root_endpoint!(eth),
        Endpoint::new(
            1,
            devices!(DEV_TYPE_CASTING_VIDEO_PLAYER),
            clusters!(
                desc::DescHandler::CLUSTER,
                MediaHandler::CLUSTER,
                ContentHandler::CLUSTER,
                KeypadInputHandler::CLUSTER,
                TestOnOffDeviceLogic::CLUSTER
            ),
        ),
    ],
};

/// The Data Model handler + meta-data for our Matter device.
/// The handler is the root endpoint 0 handler plus the Media Player cluster handlers.
fn data_model<'a, OH: OnOffHooks, LH: LevelControlHooks>(
    matter: &'a Matter<'a>,
    mut rand: impl Rng + Copy,
    on_off: &'a on_off::OnOffHandler<'a, OH, LH>,
) -> impl DataModel + 'a {
    (
        NODE,
        EmptyHandler
            .chain(
                |e, _| e == ROOT_ENDPOINT_ID,
                Async(MatterStack::<0, EthNetwork>::root_handler(
                    matter,
                    &(),
                    rand,
                )),
            )
            .chain(
                |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 1 && c == MediaHandler::CLUSTER.id,
                MediaHandler::new(Dataver::new_rand(&mut rand)).adapt(),
            )
            .chain(
                |e, c| e == 1 && c == ContentHandler::CLUSTER.id,
                ContentHandler::new(Dataver::new_rand(&mut rand)).adapt(),
            )
            .chain(
                |e, c| e == 1 && c == KeypadInputHandler::CLUSTER.id,
                KeypadInputHandler::new(Dataver::new_rand(&mut rand)).adapt(),
            )
            .chain(
                |e, c| e == 1 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off)),
            ),
    )
}

/// A sample NOOP handler for the MediaPlayback cluster.
pub struct MediaHandler {
    dataver: Dataver,
    state: Cell<media_playback::PlaybackStateEnum>,
}

impl MediaHandler {
    /// Create a new instance of the handler
    pub const fn new(dataver: Dataver) -> Self {
        Self {
            dataver,
            state: Cell::new(media_playback::PlaybackStateEnum::NotPlaying),
        }
    }

    /// Adapt the handler instance to the generic `rs-matter` `AsyncHandler` trait
    pub const fn adapt(self) -> media_playback::HandlerAsyncAdaptor<Self> {
        media_playback::HandlerAsyncAdaptor(self)
    }

    /// Update the state of the handler
    fn set_state(&self, state: PlaybackStateEnum, ctx: impl InvokeContext) {
        let old_state = self.state.replace(state);

        if old_state != state {
            // Update the cluster data version and notify potential subscribers
            ctx.notify_own_attr_changed(media_playback::AttributeId::CurrentState as _);
        }
    }
}

impl media_playback::ClusterAsyncHandler for MediaHandler {
    /// The metadata cluster definition corresponding to the handler
    const CLUSTER: Cluster<'static> = media_playback::FULL_CLUSTER
        .with_attrs(with!(required))
        .with_cmds(with!(
            media_playback::CommandId::Play
                | media_playback::CommandId::Pause
                | media_playback::CommandId::Stop
        ));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    async fn current_state(
        &self,
        _ctx: impl ReadContext,
    ) -> Result<media_playback::PlaybackStateEnum, Error> {
        Ok(self.state.get())
    }

    // `AvailableCommands` and `ContentInfo` are mandatory `MediaPlayback`
    // attributes in the Matter 1.6.1 IDL but do not exist at all in 1.6.0,
    // which is what this crate currently generates against. Kept commented, to
    // be restored together with `CSA_STANDARD_CLUSTERS_IDL_V1_6_1_0`.
    //
    // /// This example accepts a fixed set of commands that never varies with
    // /// the playback state, so there is no dynamic list to report and the
    // /// attribute reads as null.
    // async fn available_commands<P: TLVBuilderParent>(
    //     &self,
    //     _ctx: impl ReadContext,
    //     builder: ArrayAttributeRead<
    //         NullableBuilder<P, ToTLVArrayBuilder<P, u32>>,
    //         ToTLVBuilder<P, u32>,
    //     >,
    // ) -> Result<P, Error> {
    //     match builder {
    //         ArrayAttributeRead::ReadAll(builder) | ArrayAttributeRead::ReadNone(builder) => {
    //             builder.null()
    //         }
    //         // A null list has no elements to index into
    //         ArrayAttributeRead::ReadOne(..) => Err(ErrorCode::ConstraintError.into()),
    //     }
    // }
    //
    // /// This example tracks no metadata about what is playing, so the
    // /// attribute reads as null.
    // async fn content_info<P: TLVBuilderParent>(
    //     &self,
    //     _ctx: impl ReadContext,
    //     builder: NullableBuilder<P, ContentInfoStructBuilder<P>>,
    // ) -> Result<P, Error> {
    //     builder.null()
    // }

    async fn handle_play<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        response: media_playback::PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        info!("Playback started");

        self.set_state(PlaybackStateEnum::Playing, ctx);

        Ok(response.status(StatusEnum::Success)?.data(None)?.end()?)
    }

    async fn handle_pause<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        info!("Playback paused");

        self.set_state(PlaybackStateEnum::Paused, ctx);

        Ok(response.status(StatusEnum::Success)?.data(None)?.end()?)
    }

    async fn handle_stop<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        info!("Playback stopped");

        self.set_state(PlaybackStateEnum::NotPlaying, ctx);

        Ok(response.status(StatusEnum::Success)?.data(None)?.end()?)
    }

    async fn handle_start_over<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_previous<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_next<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_rewind<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _request: RewindRequest<'_>,
        _response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_fast_forward<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _request: FastForwardRequest<'_>,
        _response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_skip_forward<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _request: SkipForwardRequest<'_>,
        _response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_skip_backward<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _request: SkipBackwardRequest<'_>,
        _response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_seek<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _request: SeekRequest<'_>,
        _response: PlaybackResponseBuilder<P>,
    ) -> Result<P, Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_activate_audio_track(
        &self,
        _ctx: impl InvokeContext,
        _request: ActivateAudioTrackRequest<'_>,
    ) -> Result<(), Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_activate_text_track(
        &self,
        _ctx: impl InvokeContext,
        _request: ActivateTextTrackRequest<'_>,
    ) -> Result<(), Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }

    async fn handle_deactivate_text_track(&self, _ctx: impl InvokeContext) -> Result<(), Error> {
        // Not supported
        Err(ErrorCode::InvalidCommand.into())
    }
}

#[derive(Clone, Debug)]
pub struct ContentHandler {
    dataver: Dataver,
}

impl ContentHandler {
    pub const fn new(dataver: Dataver) -> Self {
        Self { dataver }
    }

    /// Adapt the handler instance to the generic `rs-matter` `AsyncHandler` trait
    pub const fn adapt(self) -> content_launcher::HandlerAsyncAdaptor<Self> {
        content_launcher::HandlerAsyncAdaptor(self)
    }
}

impl content_launcher::ClusterAsyncHandler for ContentHandler {
    const CLUSTER: Cluster<'static> = content_launcher::FULL_CLUSTER
        .with_features(0b11)
        .with_attrs(
            with!(required; content_launcher::AttributeId::AcceptHeader | content_launcher::AttributeId::SupportedStreamingProtocols),
        )
        .with_cmds(with!(content_launcher::CommandId::LaunchURL | content_launcher::CommandId::LaunchContent));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    async fn accept_header<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<Utf8StrArrayBuilder<P>, Utf8StrBuilder<P>>,
    ) -> Result<P, Error> {
        const RANDOM_MEDIA_HEADERS: &[&str] = &[
            "audio/mpeg",
            "audio/aac",
            "audio/ogg",
            "video/mp4",
            "video/webm",
            "video/ogg",
            "video/x-matroska",
            "video/x-msvideo",
            "video/x-flv",
            "application/x-mpegURL",
            "application/dash+xml",
            "application/vnd.apple.mpegurl",
            "application/x-matroska",
        ];

        // TODO
        match builder {
            ArrayAttributeRead::ReadAll(mut builder) => {
                for header in RANDOM_MEDIA_HEADERS {
                    builder = builder.push(header)?;
                }

                Ok(builder.end()?)
            }
            ArrayAttributeRead::ReadOne(index, builder) => {
                let index = index as usize;

                if index >= RANDOM_MEDIA_HEADERS.len() {
                    return Err(ErrorCode::ConstraintError.into());
                }

                Ok(builder.set(RANDOM_MEDIA_HEADERS[index])?)
            }
            ArrayAttributeRead::ReadNone(builder) => Ok(builder.end()?),
        }
    }

    async fn supported_streaming_protocols(
        &self,
        _ctx: impl ReadContext,
    ) -> Result<SupportedProtocolsBitmap, Error> {
        Ok(SupportedProtocolsBitmap::all())
    }

    async fn handle_launch_url<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        request: LaunchURLRequest<'_>,
        response: LauncherResponseBuilder<P>,
    ) -> Result<P, Error> {
        info!("Launching URL: {}", request.content_url()?);

        Ok(response
            .status(content_launcher::StatusEnum::Success)?
            .data(None)?
            .end()?)
    }

    async fn handle_launch_content<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        request: LaunchContentRequest<'_>,
        response: LauncherResponseBuilder<P>,
    ) -> Result<P, Error> {
        info!("Launching content: {:?}", request.data()?);

        Ok(response
            .status(content_launcher::StatusEnum::Success)?
            .data(None)?
            .end()?)
    }

    // `ContentReplicationRequest` and `PlayPreset` are `ContentLauncher`
    // commands in the Matter 1.6.1 IDL only - 1.6.0 has neither. Neither is
    // listed in `CLUSTER`'s `with_cmds(..)` above, so they were never
    // dispatched; the trait merely required them to exist. Kept commented, to
    // be restored together with `CSA_STANDARD_CLUSTERS_IDL_V1_6_1_0`.
    //
    // async fn handle_content_replication_request<P: TLVBuilderParent>(
    //     &self,
    //     _ctx: impl InvokeContext,
    //     _response: ContentReplicationResponseBuilder<P>,
    // ) -> Result<P, Error> {
    //     Err(ErrorCode::CommandNotFound.into())
    // }
    //
    // async fn handle_play_preset(
    //     &self,
    //     _ctx: impl InvokeContext,
    //     _request: PlayPresetRequest<'_>,
    // ) -> Result<(), Error> {
    //     Err(ErrorCode::CommandNotFound.into())
    // }
}

#[derive(Clone, Debug)]
pub struct KeypadInputHandler {
    dataver: Dataver,
}

impl KeypadInputHandler {
    pub const fn new(dataver: Dataver) -> Self {
        Self { dataver }
    }

    /// Adapt the handler instance to the generic `rs-matter` `AsyncHandler` trait
    pub const fn adapt(self) -> keypad_input::HandlerAsyncAdaptor<Self> {
        keypad_input::HandlerAsyncAdaptor(self)
    }
}

impl keypad_input::ClusterAsyncHandler for KeypadInputHandler {
    const CLUSTER: Cluster<'static> = keypad_input::FULL_CLUSTER
        .with_attrs(with!(required))
        .with_cmds(with!(keypad_input::CommandId::SendKey));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    async fn handle_send_key<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        request: SendKeyRequest<'_>,
        response: SendKeyResponseBuilder<P>,
    ) -> Result<P, Error> {
        info!(
            "KeypadInputHandler: Received SendKey command {:?}",
            request.key_code()?
        );

        Ok(response
            .status(keypad_input::StatusEnum::UnsupportedKey)?
            .end()?)
    }
}
