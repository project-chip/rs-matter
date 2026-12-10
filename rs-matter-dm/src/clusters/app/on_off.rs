/*
 *
 *    Copyright (c) 2022-2026 Project CHIP Authors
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

//! Implementation of the Matter On/Off cluster.
//!
//! This module provides the core logic and state management for the OnOff cluster as defined by the Matter specification v1.3.
//!
//! Key features:
//! - Provides hooks for device-specific logic via the `OnOffHooks` trait.
//! - Validates cluster configuration and feature dependencies.
//! - Manages OnWithTimedOff guards and OffWithEffect transitions.
//! - Provides coupling with a LevelControl cluster on the same endpoint.
//!
//! Unsupported features:
//! - The attribute and logic related to the Scenes cluster are not fully implemented since the Scenes cluster is not yet implemented.

use core::cell::Cell;
use core::future::Future;
use core::pin::pin;

use crate::dm::clusters::app::deferred_persist::DeferredPersist;
use crate::dm::clusters::app::level_control::{LevelControlHandler, LevelControlHooks};
use crate::dm::clusters::decl::scenes_management::{
    AttributeValuePairStruct, AttributeValuePairStructArrayBuilder,
};
use crate::dm::clusters::decl::{level_control, on_off};
use crate::dm::clusters::mode_select::OnModeApplier;
use crate::dm::clusters::scenes::{
    AttributeValuePairPush as _, SceneClusterHandler, SceneInvalidator,
};
use crate::dm::EndptId;
use crate::dm::{
    AttrId, Cluster, ClusterId, Dataver, HandlerContext, InvokeContext, LifecycleOp, ReadContext,
    WriteContext,
};
use crate::error::{Error, ErrorCode};
use crate::persist::{KvBlobStoreAccess, Persist};
use crate::tlv::{FromTLV, TLVArray, TLVBuilderParent, ToTLV};
use crate::utils::futures::{select3, select4, Either3, Either4};

pub use crate::dm::clusters::decl::on_off::*;

use crate::tlv::Nullable;
use crate::utils::cell::RefCell;
use crate::utils::sync::blocking::Mutex;
use crate::utils::sync::{MaybeSend, MaybeSendSync, Signal};
use crate::utils::timers::Timer;

/// Messages passed to the `notify` closure in `OnOffHooks::run()` method.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum OutOfBandMessage {
    /// Indicates to the handler that the device has switched itself on (`true`) or off (`false`),
    /// e.g. via a physical switch, and the Matter state should follow. The device is not driven.
    Update(bool),
    /// Indicates to the handler that a request to change the state to On has been made.
    /// This will change the state of the device if and when appropriate according to the Matter logic.
    On,
    /// Indicates to the handler that a request to change the state to Off has been made.
    /// This will change the state of the device if and when appropriate according to the Matter logic.
    Off,
    /// Indicates to the handler that a request to toggle the OnOff state has been made.
    /// This will change the state of the device if and when appropriate according to the Matter logic.
    Toggle,
}

/// A rust friendly combined enum that groups the effect and its variant.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum EffectVariantEnum {
    DelayedAllOff(DelayedAllOffEffectVariantEnum),
    DyingLight(DyingLightEffectVariantEnum),
}

// The state of the internal OnOff state machine.
#[derive(Clone, Copy, PartialEq)]
enum OnOffClusterState {
    On,
    Off,
    TimedOn,
    DelayedOff,
}

// Internal enum for managing sending commands to the state machine.
enum OnOffCommand {
    Off,
    On,
    Toggle,
    OffWithEffect(EffectVariantEnum),
    OnWithTimedOff,
    CoupledClusterOn,
    CoupledClusterOff,
    // This indicates that the physical state of the device has changed and our state machine should
    // reflect that without making any changes to the state of the device.
    Update(bool),
}

/// The attributes the handler persists under its KV key.
#[derive(Debug, Clone, FromTLV, ToTLV)]
struct PersistedAttrs {
    on_off: bool,
    start_up_on_off: Option<StartUpOnOffEnum>,
}

struct OnOffState {
    state: OnOffClusterState,
    global_scene_control: bool,
    on_time: u16,
    off_wait_time: u16,
    start_up_on_off: Option<StartUpOnOffEnum>,
}

impl OnOffState {
    pub const fn new(on: bool, start_up_on_off: Option<StartUpOnOffEnum>) -> Self {
        Self {
            state: if on {
                OnOffClusterState::On
            } else {
                OnOffClusterState::Off
            },
            global_scene_control: true,
            on_time: 0,
            off_wait_time: 0,
            start_up_on_off,
        }
    }
}

/// Implementation of the Matter On/Off cluster handler.
///
/// This struct provides the logic for managing the On/Off cluster state machine, handling commands,
/// attributes, and feature dependencies as specified by the Matter specification. It supports coupling
/// with a LevelControl cluster, manages timed transitions, and enforces feature-specific requirements.
///
/// # Usage
/// - Implement the `OnOffHooks` trait to drive the device and handle effects.
/// - Instantiate with a `Dataver` and user-provided `OnOffHooks` implementation.
/// - Initialise and optionally couple with a LevelControl cluster via `init`.
/// - Use the async `run` method to process incoming commands and manage state transitions.
///
/// # Panics
/// - The handler will panic during initialisation if the cluster configuration is invalid or missing required
///   attributes/commands for enabled features.
// TODO:
// #[derive(Clone, Debug)]
// #[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct OnOffHandler<'a, H: OnOffHooks, LH: LevelControlHooks> {
    dataver: Dataver,
    endpoint_id: EndptId,
    kv_key: u16,
    hooks: H,
    level_control_handler: Mutex<Cell<Option<&'a LevelControlHandler<'a, LH, H>>>>,
    /// Set via [`OnOffHandler::with_scene_invalidator`] when this
    /// device hosts Scenes Management on the same endpoint.
    scene_invalidator: Mutex<Cell<Option<&'a dyn SceneInvalidator>>>,
    /// Set via [`OnOffHandler::with_on_mode_applier`] when this endpoint also
    /// hosts a ModeSelect cluster with the `ON_OFF` feature.
    on_mode_applier: Mutex<Cell<Option<&'a dyn OnModeApplier>>>,
    /// The `OnOff` attribute. Kept apart from `state`, as the coupled clusters
    /// read it while `state` might be borrowed.
    on_off: Mutex<Cell<bool>>,
    state: Mutex<RefCell<OnOffState>>,
    state_change_signal: Signal<Option<OnOffCommand>>,
    persist: DeferredPersist,
}

impl<H: OnOffHooks> OnOffHandler<'_, H, NoLevelControl> {
    /// Creates a new `OnOffHandler` with the given hooks which is **not** coupled with a `LevelControl` handler.
    ///
    /// NOTE: This constructor automatically calls `init` with no coupled `LevelControl` handler.
    ///
    /// # Arguments
    /// - `kv_key` - The KV store key under which the handler persists its attributes; see [`OnOffHandler::new`].
    /// - `hooks` - A reference to the struct implementing the device-specific on/off logic.
    pub fn new_standalone(dataver: Dataver, endpoint_id: EndptId, kv_key: u16, hooks: H) -> Self {
        let this = Self::new(dataver, endpoint_id, kv_key, hooks);

        this.init(None);

        this
    }
}

impl<'a, H: OnOffHooks, LH: LevelControlHooks> OnOffHandler<'a, H, LH> {
    /// Creates a new `OnOffHandler` with the given hooks.
    ///
    /// # Arguments
    /// - `kv_key` - The KV store key under which the handler persists its non-volatile
    ///   attributes (`OnOff`, `StartUpOnOff`). Must be unique across everything stored in
    ///   the KV store, e.g. a key in the vendor range starting at [`crate::persist::VENDOR_KEYS_START`].
    /// - `hooks` - A reference to the struct implementing the device-specific on/off logic.
    ///
    /// # Usage
    /// - Initialise and optionally couple with a LevelControl handler via `init`.
    pub fn new(dataver: Dataver, endpoint_id: EndptId, kv_key: u16, hooks: H) -> Self {
        Self {
            dataver,
            endpoint_id,
            kv_key,
            hooks,
            level_control_handler: Mutex::new(Cell::new(None)),
            scene_invalidator: Mutex::new(Cell::new(None)),
            on_mode_applier: Mutex::new(Cell::new(None)),
            on_off: Mutex::new(Cell::new(H::ON_OFF)),
            state: Mutex::new(RefCell::new(OnOffState::new(H::ON_OFF, H::START_UP_ON_OFF))),
            state_change_signal: Signal::new(None),
            persist: DeferredPersist::new(),
        }
    }

    /// Checks that the cluster is correctly configured, including required attributes, commands, and feature dependencies.
    ///
    /// # Panics
    ///
    /// Panics with an error message if the handler's cluster configuration (`Self::CLUSTER`) is misconfigured.
    fn validate(&self) {
        if Self::CLUSTER.revision != 6 {
            panic!(
                "OnOff validation: incorrect version number: expected 6 got {}",
                Self::CLUSTER.revision
            );
        }

        // Check for mandatory attributes
        if Self::CLUSTER.attribute(AttributeId::OnOff as _).is_none() {
            panic!("OnOff validation: missing required attribute: OnOff");
        }

        // Check for mandatory commands
        if Self::CLUSTER.command(CommandId::Off as _).is_none() {
            panic!("OnOff validation: missing required command: Off");
        }

        // Check LIGHTING feature requirements
        if Self::supports_feature(on_off::Feature::LIGHTING.bits()) {
            if Self::CLUSTER
                .attribute(AttributeId::GlobalSceneControl as _)
                .is_none()
                || Self::CLUSTER.attribute(AttributeId::OnTime as _).is_none()
                || Self::CLUSTER
                    .attribute(AttributeId::OffWaitTime as _)
                    .is_none()
                || Self::CLUSTER
                    .attribute(AttributeId::StartUpOnOff as _)
                    .is_none()
            {
                panic!("OnOff validation: missing attributes required by LIGHTING feature: GlobalSceneControl, OnTime, OffWaitTime, StartUpOnOff")
            }

            if Self::CLUSTER
                .command(CommandId::OffWithEffect as _)
                .is_none()
                || Self::CLUSTER
                    .command(CommandId::OnWithRecallGlobalScene as _)
                    .is_none()
                || Self::CLUSTER
                    .command(CommandId::OnWithTimedOff as _)
                    .is_none()
            {
                panic!("OnOff validation: missing commands required by LIGHTING feature: OffWithEffect, OnWithRecallGlobalScene, OnWithTimedOff")
            }
        }

        // Check OFFONLY feature requirements
        if Self::supports_feature(on_off::Feature::OFF_ONLY.bits())
            && (Self::CLUSTER.command(CommandId::On as _).is_some()
                || Self::CLUSTER.command(CommandId::Toggle as _).is_some())
        {
            panic!("OnOff validation: extra commands while using OFFONLY feature: On, Toggle")
        }
    }

    /// Wire the coupled handlers and validate the handler setup.
    ///
    /// The persisted `OnOff` state and the `StartUpOnOff` behaviour are applied
    /// later, on [`LifecycleOp::Startup`].
    ///
    /// # Parameters
    /// *level_control_handler: the LevelControlHandler instance coupled with this OnOffHandler, i.e. the LevelControl cluster on the same endpoint.
    ///
    /// # Panics
    ///
    /// panics if the `state`'s `CLUSTER` is misconfigured.
    pub fn init(&self, level_control_handler: Option<&'a LevelControlHandler<'a, LH, H>>) {
        // Wire any coupled clusters
        self.level_control_handler
            .lock(|h| h.set(level_control_handler));

        self.validate();
    }

    /// Restore the persisted attributes, apply the `StartUpOnOff` attribute and
    /// switch the device to the resulting state.
    fn startup(&self, ctx: impl HandlerContext) -> Result<(), Error> {
        if let Some(persisted) = Persist::new(ctx.kv()).load_tlv::<PersistedAttrs>(self.kv_key)? {
            self.on_off.lock(|on_off| on_off.set(persisted.on_off));
            self.with_state(|state| state.start_up_on_off = persisted.start_up_on_off);
        }

        // StartUpOnOff Attribute
        // This attribute SHALL define the desired startup behavior of a device when it is supplied with power
        // and this state SHALL be reflected in the OnOff attribute. If the value is null, the OnOff attribute is
        // set to its previous value. Otherwise, the behavior is defined in the table defining StartUpOnOffEnum.
        // todo: Implement checking the reason for reboot.
        // This behavior does not apply to reboots associated with OTA. After an OTA restart, the OnOff
        // attribute SHALL return to its value prior to the restart.
        let previous = self.on_off();
        let on = match self.with_state(|state| state.start_up_on_off) {
            Some(StartUpOnOffEnum::Off) => false,
            Some(StartUpOnOffEnum::On) => true,
            Some(StartUpOnOffEnum::Toggle) => !previous,
            None => previous,
        };

        // Put the device in the (restored) state the `OnOff` attribute represents.
        self.hooks.set_on_off(on);
        self.on_off.lock(|on_off| on_off.set(on));

        if on != previous {
            self.persist.mark_dirty();
        }

        self.with_state(|state| {
            state.state = if on {
                OnOffClusterState::On
            } else {
                OnOffClusterState::Off
            }
        });

        ctx.notify_cluster_changed(self.endpoint_id, Self::CLUSTER.id);

        Ok(())
    }

    /// Reset the configuration attributes to their initial values and remove the
    /// persisted attributes. The device keeps its current on/off state.
    fn factory_reset(&self, ctx: impl HandlerContext) -> Result<(), Error> {
        self.persist.clear();

        self.with_state(|state| *state = OnOffState::new(self.on_off(), H::START_UP_ON_OFF));

        ctx.notify_cluster_changed(self.endpoint_id, Self::CLUSTER.id);

        Ok(Persist::new(ctx.kv()).remove(self.kv_key)?)
    }

    /// The attributes to persist, as they are now.
    fn persisted(&self) -> PersistedAttrs {
        PersistedAttrs {
            on_off: self.on_off(),
            start_up_on_off: self.with_state(|state| state.start_up_on_off),
        }
    }

    /// Save the persisted attributes now.
    fn save(&self, kv: impl KvBlobStoreAccess) -> Result<(), Error> {
        self.persist.clear();

        Ok(Persist::new(kv).store_tlv(self.kv_key, self.persisted())?)
    }

    /// Switch the device on or off and record the new `OnOff` value.
    fn drive_on_off(&self, on: bool) {
        self.hooks.set_on_off(on);
        self.on_off.lock(|on_off| on_off.set(on));
        self.persist.mark_dirty();
    }

    /// Adapt the handler instance to the generic `rs-matter` `Handler` trait
    pub const fn adapt(self) -> HandlerAdaptor<Self> {
        HandlerAdaptor(self)
    }

    /// Attach a [`SceneInvalidator`] — typically the
    /// [`crate::dm::clusters::scenes::ScenesState`] backing Scenes
    /// Management on the same endpoint — so command-driven `OnOff`
    /// mutations flip `SceneValid → false` for any recalled scene.
    /// No-op when unset.
    pub fn with_scene_invalidator(self, invalidator: &'a dyn SceneInvalidator) -> Self {
        self.scene_invalidator
            .lock(|cell| cell.set(Some(invalidator)));
        self
    }

    /// Attach an [`OnModeApplier`] — the
    /// [`ModeSelectHandler`](crate::dm::clusters::mode_select::ModeSelectHandler)
    /// serving ModeSelect on this same endpoint — so an OFF -> ON transition
    /// applies its `OnMode`, per the ModeSelect `ON_OFF` feature. No-op when
    /// unset.
    ///
    /// Note that the spec's "OnMode with Power Up" variant (apply `OnMode` at
    /// boot when `StartUpOnOff` is `On`) is not covered by this: the startup
    /// path sets the OnOff state directly rather than going through the
    /// OFF -> ON transition.
    pub fn with_on_mode_applier(self, applier: &'a dyn OnModeApplier) -> Self {
        self.on_mode_applier.lock(|cell| cell.set(Some(applier)));
        self
    }

    /// Apply the coupled ModeSelect's `OnMode`, reporting `CurrentMode` if it
    /// moved. No-op unless [`OnOffHandler::with_on_mode_applier`] was called.
    fn apply_on_mode(&self, ctx: impl HandlerContext) {
        let Some(applier) = self.on_mode_applier.lock(|cell| cell.get()) else {
            return;
        };

        if let Some((cluster_id, attr_id)) = applier.apply_on_mode() {
            ctx.notify_attr_changed(self.endpoint_id, cluster_id, attr_id);
        }
    }

    fn notify_scenable_changed(&self) {
        if let Some(inv) = self.scene_invalidator.lock(|cell| cell.get()) {
            inv.scenable_attribute_changed(self.endpoint_id);
        }
    }

    /// Request an out-of-band change to the OnOff state.
    /// This method can be used, for example, when the device state changes due to physical interactions
    /// or when the device autonomously decides to change its state.
    ///
    /// This method behaves the same as the OnOff cluster's On or Off commands.
    /// I.e, This method will trigger the appropriate state change logic, including any coupled cluster interactions,
    /// feature-dependent attribute updates and device-specific update logic.
    pub fn set_on_off(&self, on: bool) {
        match on {
            true => self.state_change_signal.signal(OnOffCommand::On),
            false => self.state_change_signal.signal(OnOffCommand::Off),
        }
    }

    // Allows coupled clusters or user code to get the on_off state.
    pub fn on_off(&self) -> bool {
        self.on_off.lock(|on_off| on_off.get())
    }

    /// Sets the on_off state to true and updates the off_wait_time and global_scene_control accordingly.
    /// If not initiated by LevelControl and LevelControl cluster is coupled, call the LevelControl coupling logic.
    fn set_on(
        &self,
        state: &mut OnOffState,
        level_control_initiated: bool,
        scene_apply: bool,
        ctx: impl HandlerContext,
    ) {
        if self.on_off() {
            return;
        }

        // On Command
        // ... on receipt of the On command, a server SHALL set the OnOff attribute to TRUE.
        self.drive_on_off(true);

        let lighting_attrs_updated = Self::update_attr_on(state);

        ctx.notify_attr_changed(self.endpoint_id, Self::CLUSTER.id, AttributeId::OnOff as _);
        // Scene-recall mutations transition *into* the recalled state,
        // so they must not trigger `SceneValid` drift-detection.
        if !scene_apply {
            self.notify_scenable_changed();
        }
        if lighting_attrs_updated {
            // `update_attr_on` may have forced OffWaitTime to 0 and GlobalSceneControl to TRUE
            ctx.notify_attr_changed(
                self.endpoint_id,
                Self::CLUSTER.id,
                AttributeId::OffWaitTime as _,
            );
            ctx.notify_attr_changed(
                self.endpoint_id,
                Self::CLUSTER.id,
                AttributeId::GlobalSceneControl as _,
            );
        }

        // ModeSelect `ON_OFF` coupling: only OFF -> ON applies `OnMode`, which
        // is exactly this path - `set_on` returned early if we were already on.
        self.apply_on_mode(&ctx);

        // LevelControl coupling logic defined in the spec
        if !level_control_initiated {
            if let Some(level_control_handler) = self.level_control_handler.lock(|h| h.get()) {
                level_control_handler.coupled_on_off_cluster_on_off_state_change(true);
            }
        }
    }

    // Updates Matter attributes when the state changes to On.
    // Returns true if attributes have been updated and hence Matter notification is required.
    fn update_attr_on(state: &mut OnOffState) -> bool {
        // Note: The OnTime, OffWaitTime and GlobalScenesControl attributes are only supported and must
        // be supported when the LIGHTING feature is enabled.
        // This configuration is ensured by the validate method upon initialisation.
        if Self::supports_feature(on_off::Feature::LIGHTING.bits()) {
            // On Command
            // ... when the OnTime and OffWaitTime attributes are both supported, if the value of the
            // OnTime attribute is equal to 0, the server SHALL set the OffWaitTime attribute to 0.
            if state.on_time == 0 {
                state.off_wait_time = 0;
            }

            // GlobalSceneControl Attribute
            // This attribute SHALL be set to TRUE after the reception of a command which causes the OnOff
            // attribute to be set to TRUE, such as a standard On command, a MoveToLevel(WithOnOff) command,
            // a RecallScene command or a OnWithRecallGlobalScene command.
            state.global_scene_control = true;

            return true;
        }
        false
    }

    /// Sets the on_off state to false.
    /// If a LevelControl cluster is coupled with this OnOff cluster and this command was not initiated by the
    /// LevelControl cluster, the coupled flow is initiated.
    /// In this case, the method will not set the on_off state to false and returns false.
    /// Otherwise, we set the on_off state to false and return true.
    /// The return boolean indicates if the on_off state has been set.
    fn set_off(
        &self,
        state: &mut OnOffState,
        level_control_initiated: bool,
        scene_apply: bool,
        ctx: impl HandlerContext,
    ) -> bool {
        if !self.on_off() {
            return true;
        }

        let on_time_updated = Self::update_attr_off(state);

        // LevelControl coupling logic defined in the spec
        let level_control_handler = self.level_control_handler.lock(|h| h.get());
        if let Some(level_control_handler) = level_control_handler {
            if !level_control_initiated {
                level_control_handler.coupled_on_off_cluster_on_off_state_change(false);

                if on_time_updated {
                    ctx.notify_attr_changed(
                        self.endpoint_id,
                        Self::CLUSTER.id,
                        AttributeId::OnOff as _,
                    );
                    // `update_attr_off` forced OnTime to 0
                    ctx.notify_attr_changed(
                        self.endpoint_id,
                        Self::CLUSTER.id,
                        AttributeId::OnTime as _,
                    );
                }

                // When calling the LevelControl with false (off), the levelControl cluster will call
                // back into the OnOff cluster to set the OnOff attribute to false when it is done.
                // Hence, we return without setting the on_off attribute.
                return false;
            }
        }

        // Off Command
        // On receipt of the Off command, a server SHALL set the OnOff attribute to FALSE.
        self.drive_on_off(false);
        ctx.notify_attr_changed(self.endpoint_id, Self::CLUSTER.id, AttributeId::OnOff as _);
        // See `set_on` for why this is gated by `scene_apply`.
        if !scene_apply {
            self.notify_scenable_changed();
        }
        if on_time_updated {
            // `update_attr_off` forced OnTime to 0
            ctx.notify_attr_changed(self.endpoint_id, Self::CLUSTER.id, AttributeId::OnTime as _);
        }

        true
    }

    // Update Matter attributes when the state changes to Off.
    // Returns true if attributes have been updated and hence Matter notification is required.
    fn update_attr_off(state: &mut OnOffState) -> bool {
        if Self::supports_feature(on_off::Feature::LIGHTING.bits()) && state.on_time != 0 {
            // Off Command
            // ... when the OnTime attribute is supported, the server SHALL set the OnTime attribute to 0.
            state.on_time = 0;
            return true;
        }
        false
    }

    fn supports_feature(features: u32) -> bool {
        H::CLUSTER.feature_map & features != 0
    }

    // Updates the state of the state machine and Matter attributes to match the state of the physical device.
    // The state of the physical device is not modified.
    fn update(&self, state: &mut OnOffState, on: bool, ctx: impl HandlerContext) {
        if on != self.on_off() {
            self.on_off.lock(|on_off| on_off.set(on));
            self.persist.mark_dirty();
            self.notify_scenable_changed();
        }

        match on {
            true => {
                if state.state == OnOffClusterState::On {
                    return;
                }

                state.state = OnOffClusterState::On;

                let lighting_attrs_updated = Self::update_attr_on(state);

                ctx.notify_attr_changed(
                    self.endpoint_id,
                    Self::CLUSTER.id,
                    AttributeId::OnOff as _,
                );
                if lighting_attrs_updated {
                    ctx.notify_attr_changed(
                        self.endpoint_id,
                        Self::CLUSTER.id,
                        AttributeId::OffWaitTime as _,
                    );
                    ctx.notify_attr_changed(
                        self.endpoint_id,
                        Self::CLUSTER.id,
                        AttributeId::GlobalSceneControl as _,
                    );
                }
            }
            false => {
                if state.state == OnOffClusterState::Off {
                    return;
                }

                state.state = OnOffClusterState::Off;

                let on_time_updated = Self::update_attr_off(state);

                ctx.notify_attr_changed(
                    self.endpoint_id,
                    Self::CLUSTER.id,
                    AttributeId::OnOff as _,
                );
                if on_time_updated {
                    ctx.notify_attr_changed(
                        self.endpoint_id,
                        Self::CLUSTER.id,
                        AttributeId::OnTime as _,
                    );
                }
            }
        }
    }

    async fn state_machine(&self, command: OnOffCommand, ctx: impl HandlerContext) {
        enum Outcome {
            Done,
            Continue,
            OffWithEffect {
                effect_variant: EffectVariantEnum,
                final_state: OnOffClusterState,
            },
            Delay,
        }

        loop {
            let outcome = self.with_state(|state| {
                match state.state {
                    OnOffClusterState::On => match command {
                        OnOffCommand::Off | OnOffCommand::Toggle => {
                            if self.set_off(state, false, false, &ctx) {
                                state.state = OnOffClusterState::Off;
                            }
                            Outcome::Done
                        }
                        OnOffCommand::CoupledClusterOff => {
                            self.set_off(state, true, false, &ctx);
                            state.state = OnOffClusterState::Off;
                            Outcome::Done
                        }
                        OnOffCommand::On | OnOffCommand::CoupledClusterOn => Outcome::Done,
                        OnOffCommand::OffWithEffect(effect) => {
                            // Effect on Receipt
                            // On receipt of the OffWithEffect command the server SHALL check the value of the
                            // GlobalSceneControl attribute.
                            // If the GlobalSceneControl attribute is equal to TRUE, the server SHALL store its settings in its global
                            // scene then set the GlobalSceneControl attribute to FALSE...
                            // todo: store the GlobalSceneControl setting (true) in the global scene.
                            let gsc_changed = state.global_scene_control;
                            state.global_scene_control = false;
                            if gsc_changed {
                                ctx.notify_attr_changed(
                                    self.endpoint_id,
                                    Self::CLUSTER.id,
                                    AttributeId::GlobalSceneControl as _,
                                );
                            }

                            Outcome::OffWithEffect {
                                effect_variant: effect,
                                final_state: OnOffClusterState::Off,
                            }
                        }
                        OnOffCommand::OnWithTimedOff => {
                            state.state = OnOffClusterState::TimedOn;
                            Outcome::Continue
                        }
                        OnOffCommand::Update(on) => {
                            self.update(state, on, &ctx);
                            Outcome::Done
                        }
                    },
                    OnOffClusterState::Off => match command {
                        OnOffCommand::Off
                        | OnOffCommand::OffWithEffect(_)
                        | OnOffCommand::CoupledClusterOff => Outcome::Done,
                        OnOffCommand::On | OnOffCommand::Toggle => {
                            state.state = OnOffClusterState::On;
                            self.set_on(state, false, false, &ctx);
                            Outcome::Done
                        }
                        OnOffCommand::CoupledClusterOn => {
                            state.state = OnOffClusterState::On;
                            self.set_on(state, true, false, &ctx);
                            Outcome::Done
                        }
                        OnOffCommand::OnWithTimedOff => {
                            state.state = OnOffClusterState::TimedOn;
                            Outcome::Continue
                        }
                        OnOffCommand::Update(on) => {
                            self.update(state, on, &ctx);
                            Outcome::Done
                        }
                    },
                    OnOffClusterState::TimedOn => {
                        match command {
                            OnOffCommand::Off | OnOffCommand::Toggle => {
                                trace!("Got Off command from TimedOn state");
                                if self.set_off(state, false, false, &ctx) {
                                    state.state = OnOffClusterState::DelayedOff;
                                    Outcome::Continue
                                } else {
                                    // If set_off returns false, we brake and expect to be called again by the CoupledClusterOff command.
                                    Outcome::Done
                                }
                            }
                            OnOffCommand::CoupledClusterOff => {
                                self.set_off(state, true, false, &ctx);
                                state.state = OnOffClusterState::DelayedOff;
                                // Same as the `Off` / `Toggle` arm above: the
                                // guarded `DelayedOff` state carries a
                                // non-zero `OffWaitTime` that the 1/10th-second
                                // update must count down to 0 (App Cluster
                                // spec). This is the path an `Off` takes when
                                // a coupled LevelControl runs its own
                                // off-transition first.
                                Outcome::Continue
                            }
                            OnOffCommand::OffWithEffect(effect) => {
                                // Effect on Receipt
                                // On receipt of the OffWithEffect command the server SHALL check the value of the
                                // GlobalSceneControl attribute.
                                // If the GlobalSceneControl attribute is equal to TRUE, the server SHALL store its settings in its global
                                // scene then set the GlobalSceneControl attribute to FALSE...
                                // todo: store the GlobalSceneControl setting (true) in the global scene.
                                let gsc_changed = state.global_scene_control;
                                state.global_scene_control = false;
                                if gsc_changed {
                                    ctx.notify_attr_changed(
                                        self.endpoint_id,
                                        Self::CLUSTER.id,
                                        AttributeId::GlobalSceneControl as _,
                                    );
                                }

                                Outcome::OffWithEffect {
                                    effect_variant: effect,
                                    final_state: OnOffClusterState::DelayedOff,
                                }
                            }
                            // Effect on Receipt
                            // If the value of the OnOff attribute is equal to TRUE and the value of the OnTime attribute is
                            // greater than zero, the server SHALL decrement the value of the OnTime attribute. If the value of
                            // the OnTime attribute reaches 0, the server SHALL set the OffWaitTime and OnOff attributes to 0
                            // and FALSE, respectively.
                            OnOffCommand::On | OnOffCommand::OnWithTimedOff => {
                                if state.on_time > 0 {
                                    state.on_time -= 1;
                                    Outcome::Delay
                                } else {
                                    state.off_wait_time = 0;
                                    if self.set_off(state, false, false, &ctx) {
                                        state.state = OnOffClusterState::Off;
                                    }
                                    Outcome::Done
                                }
                            }
                            OnOffCommand::CoupledClusterOn => {
                                // This should not be reachable as the device would already be on so a change in the LevelControl cluster cannot cause the OnOff cluster to switch to On.
                                unreachable!("CoupledClusterOn should not be reachable in TimedOn state: device is already on")
                            }
                            OnOffCommand::Update(on) => {
                                self.update(state, on, &ctx);
                                Outcome::Done
                            }
                        }
                    }
                    OnOffClusterState::DelayedOff => {
                        match command {
                            // OffWaitTime Attribute
                            // This attribute specifies the length of time (in 1/10ths second) that the Off state SHALL be guarded to
                            // prevent another OnWithTimedOff command turning the server back to its On state.
                            OnOffCommand::On | OnOffCommand::Toggle => {
                                state.state = OnOffClusterState::On;
                                self.set_on(state, false, false, &ctx);
                                Outcome::Done
                            }
                            OnOffCommand::CoupledClusterOn => {
                                state.state = OnOffClusterState::On;
                                self.set_on(state, true, false, &ctx);
                                Outcome::Done
                            }
                            OnOffCommand::Off
                            | OnOffCommand::OffWithEffect(_)
                            | OnOffCommand::OnWithTimedOff
                            | OnOffCommand::CoupledClusterOff => {
                                // Effect on Receipt
                                // If the value of the OnOff attribute is equal to FALSE and the value of the OffWaitTime attribute
                                // is greater than zero, the server SHALL decrement the value of the OffWaitTime attribute. If the
                                // value of the OffWaitTime attribute reaches 0, the server SHALL terminate the update.
                                if state.off_wait_time > 0 {
                                    state.off_wait_time -= 1;
                                    Outcome::Delay
                                } else {
                                    state.state = OnOffClusterState::Off;
                                    Outcome::Done
                                }
                            }
                            OnOffCommand::Update(on) => {
                                self.update(state, on, &ctx);
                                Outcome::Done
                            }
                        }
                    }
                }
            });

            match outcome {
                Outcome::Done => break,
                Outcome::Continue => (),
                Outcome::Delay => Timer::after_millis(100).await,
                Outcome::OffWithEffect {
                    effect_variant,
                    final_state,
                } => {
                    self.hooks.handle_off_with_effect(effect_variant).await;

                    self.with_state(|state| {
                        // This is set to true because in this case we do not want to also run the effects from the LevelControl cluster.
                        let _ = self.set_off(state, true, false, &ctx);

                        state.state = final_state;
                    });

                    // Landing in the guarded `DelayedOff` state (an
                    // `OffWithEffect` received while a timed-on cycle was
                    // running) leaves a non-zero `OffWaitTime` behind, and
                    // per App Cluster spec the 1/10th-second update must
                    // keep running until it reaches 0 - so keep looping and
                    // let the `DelayedOff` arm count it down. Any other
                    // final state has no timers left to service.
                    if final_state != OnOffClusterState::DelayedOff {
                        break;
                    }
                }
            }
        }
    }

    fn out_of_band_message(&self, message: OutOfBandMessage) {
        match message {
            OutOfBandMessage::Update(on) => {
                self.state_change_signal.signal(OnOffCommand::Update(on))
            }
            OutOfBandMessage::On => self.state_change_signal.signal(OnOffCommand::On),
            OutOfBandMessage::Off => self.state_change_signal.signal(OnOffCommand::Off),
            OutOfBandMessage::Toggle => self.state_change_signal.signal(OnOffCommand::Toggle),
        }
    }

    // The method that should be used by coupled clusters to update the on_off state.
    pub(crate) fn coupled_cluster_set_on_off(&self, on: bool) {
        info!(
            "OnOffCluster: coupled_cluster_set_on_off: Setting on_off to {}",
            on
        );

        self.with_state(|state| {
            match on {
                true => {
                    if state.state == OnOffClusterState::DelayedOff {
                        warn!("LevelControl is trying to set OnOff to true while the OnOff cluster is in the guarded 'Delayed Off' state");
                        return;
                    }

                    self.state_change_signal
                        .signal(OnOffCommand::CoupledClusterOn);
                }
                false => self
                    .state_change_signal
                    .signal(OnOffCommand::CoupledClusterOff),
            }
        })
    }

    fn with_state<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut OnOffState) -> R,
    {
        self.state.lock(|state| {
            let mut state = state.borrow_mut();

            f(&mut state)
        })
    }
}

impl<H: OnOffHooks, LH: LevelControlHooks> ClusterHandler for OnOffHandler<'_, H, LH> {
    #[doc = "The cluster-metadata corresponding to this handler trait."]
    const CLUSTER: Cluster<'static> = H::CLUSTER;

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn lifecycle(&self, ctx: impl HandlerContext, op: LifecycleOp) -> Result<(), Error> {
        match op {
            LifecycleOp::Startup => self.startup(&ctx),
            LifecycleOp::FactoryReset => self.factory_reset(&ctx),
            LifecycleOp::FabricRemoval { .. }
            | LifecycleOp::FailSafeCommit
            | LifecycleOp::FailSafeExpiry => Ok(()),
        }
    }

    async fn run(&self, ctx: impl HandlerContext) -> Result<(), Error> {
        let mut persist = pin!(self
            .persist
            .run(H::PERSIST_DELAY_MS, || self.save(ctx.kv())));

        let mut hooks_fut = pin!(self.hooks.run(|message| self.out_of_band_message(message)));

        loop {
            let mut command = match select3(
                &mut hooks_fut,
                self.state_change_signal.wait_signalled(),
                &mut persist,
            ).await {
                Either3::First(_) => panic!("OnOffHooks::run returned; implementers MUST not return. Implementations should loop forever or await core::future::pending::<()>()."),
                Either3::Second(command) => command,
                Either3::Third(_) => unreachable!(),
            };

            loop {
                match select4(
                    &mut hooks_fut,
                    self.state_machine(command, &ctx),
                    self.state_change_signal.wait_signalled(),
                    &mut persist,
                )
                .await
                {
                    Either4::First(_) => panic!("OnOffHooks::run returned; implementers MUST not return. Implementations should loop forever or await core::future::pending::<()>()."),
                    Either4::Second(_) => break,
                    Either4::Third(new_command) => command = new_command,
                    Either4::Fourth(_) => unreachable!(),
                }
            }
        }
    }

    // Attribute accessors
    fn on_off(&self, _ctx: impl ReadContext) -> Result<bool, Error> {
        Ok(OnOffHandler::on_off(self))
    }

    fn global_scene_control(&self, _ctx: impl ReadContext) -> Result<bool, Error> {
        Ok(self.with_state(|state| state.global_scene_control))
    }

    fn on_time(&self, _ctx: impl ReadContext) -> Result<u16, Error> {
        Ok(self.with_state(|state| state.on_time))
    }

    fn off_wait_time(&self, _ctx: impl ReadContext) -> Result<u16, Error> {
        Ok(self.with_state(|state| state.off_wait_time))
    }

    fn start_up_on_off(&self, _ctx: impl ReadContext) -> Result<Nullable<StartUpOnOffEnum>, Error> {
        Ok(self.with_state(|state| state.start_up_on_off).into())
    }

    fn set_on_time(&self, ctx: impl WriteContext, value: u16) -> Result<(), Error> {
        self.with_state(|state| {
            state.on_time = value;
            ctx.notify_changed();
            Ok(())
        })
    }

    fn set_off_wait_time(&self, ctx: impl WriteContext, value: u16) -> Result<(), Error> {
        self.with_state(|state| {
            state.off_wait_time = value;
            ctx.notify_changed();
            Ok(())
        })
    }

    fn set_start_up_on_off(
        &self,
        ctx: impl WriteContext,
        value: Nullable<StartUpOnOffEnum>,
    ) -> Result<(), Error> {
        let previous = self.with_state(|state| {
            core::mem::replace(&mut state.start_up_on_off, value.into_option())
        });

        // A configuration change: saved right away, so that a failed save fails the write.
        if let Err(err) = self.save(ctx.kv()) {
            self.with_state(|state| state.start_up_on_off = previous);
            return Err(err);
        }

        ctx.notify_changed();

        Ok(())
    }

    // Commands
    fn handle_off(&self, _ctx: impl InvokeContext) -> Result<(), Error> {
        self.state_change_signal.signal(OnOffCommand::Off);
        Ok(())
    }

    fn handle_on(&self, _ctx: impl InvokeContext) -> Result<(), Error> {
        self.state_change_signal.signal(OnOffCommand::On);
        Ok(())
    }

    fn handle_toggle(&self, _ctx: impl InvokeContext) -> Result<(), Error> {
        self.state_change_signal.signal(OnOffCommand::Toggle);
        Ok(())
    }

    fn handle_off_with_effect(
        &self,
        _ctx: impl InvokeContext,
        request: OffWithEffectRequest<'_>,
    ) -> Result<(), Error> {
        if !Self::supports_feature(on_off::Feature::LIGHTING.bits()) {
            // This error is currently mapped to the IM status UnsupportedCommand.
            return Err(ErrorCode::CommandNotFound.into());
        }

        let effect_variant = match request.effect_identifier() {
            Err(e) => return Err(e.into()),
            Ok(EffectIdentifierEnum::DelayedAllOff) => match request.effect_variant() {
                Err(e) => return Err(e.into()),
                // todo Impl TryFrom for DelayedAllOffEffectVariantEnum and remove this match.
                Ok(0) => EffectVariantEnum::DelayedAllOff(
                    DelayedAllOffEffectVariantEnum::DelayedOffFastFade,
                ),
                Ok(1) => EffectVariantEnum::DelayedAllOff(DelayedAllOffEffectVariantEnum::NoFade),
                Ok(2) => EffectVariantEnum::DelayedAllOff(
                    DelayedAllOffEffectVariantEnum::DelayedOffSlowFade,
                ),
                Ok(_) => return Err(ErrorCode::Failure.into()),
            },
            Ok(EffectIdentifierEnum::DyingLight) => match request.effect_variant() {
                Err(e) => return Err(e.into()),
                // todo Impl TryFrom for DyingLightEffectVariantEnum and remove this match.
                Ok(0) => {
                    EffectVariantEnum::DyingLight(DyingLightEffectVariantEnum::DyingLightFadeOff)
                }
                Ok(_) => return Err(ErrorCode::Failure.into()),
            },
        };

        self.state_change_signal
            .signal(OnOffCommand::OffWithEffect(effect_variant));

        Ok(())
    }

    fn handle_on_with_recall_global_scene(&self, _ctx: impl InvokeContext) -> Result<(), Error> {
        self.with_state(|state| {
            // Effect on Receipt
            // On receipt of the OnWithRecallGlobalScene command, if the GlobalSceneControl attribute is equal
            // to TRUE, the server SHALL discard the command.
            if state.global_scene_control {
                return Ok(());
            }

            // If the GlobalSceneControl attribute is equal to FALSE, the Scenes cluster server on the
            // same endpoint SHALL recall its global scene, updating the OnOff attribute accordingly.
            // The OnOff server SHALL then set the GlobalSceneControl attribute to TRUE.
            // Additionally, when the OnTime and OffWaitTime attributes are both supported, if the
            // value of the OnTime attribute is equal to 0, the server SHALL set the OffWaitTime
            // attribute to 0.
            self.state_change_signal.signal(OnOffCommand::On);

            Ok(())
        })
    }

    fn handle_on_with_timed_off(
        &self,
        ctx: impl InvokeContext,
        request: OnWithTimedOffRequest<'_>,
    ) -> Result<(), Error> {
        match request.on_off_control() {
            Err(e) => Err(e.into()),
            // Effect on Receipt
            // On receipt of this command, if the AcceptOnlyWhenOn sub-field of the OnOffControl field is set to 1,
            // and the value of the OnOff attribute is equal to FALSE, the command SHALL be discarded.
            Ok(ctrl)
                if ctrl.contains(OnOffControlBitmap::ACCEPT_ONLY_WHEN_ON) && !self.on_off() =>
            {
                Ok(())
            }
            Ok(_) => self.with_state(|state| {
                // If the value of the OffWaitTime attribute is greater than zero and the value of the OnOff attribute is
                // equal to FALSE, then the server SHALL set the OffWaitTime attribute to the minimum of the
                // OffWaitTime attribute and the value specified in the OffWaitTime field.
                if state.off_wait_time > 0 && !self.on_off() {
                    let new_off_wait_time = state.off_wait_time.min(request.off_wait_time()?);
                    if new_off_wait_time != state.off_wait_time {
                        state.off_wait_time = new_off_wait_time;
                        ctx.notify_own_attr_changed(AttributeId::OffWaitTime as _);
                    }
                }
                // In all other cases, the server SHALL set the OnTime attribute to the maximum of the OnTime
                // attribute and the value specified in the OnTime field, set the OffWaitTime attribute to the value
                // specified in the OffWaitTime field and set the OnOff attribute to TRUE.
                else {
                    let new_on_time = state.on_time.max(request.on_time()?);
                    let new_off_wait_time = request.off_wait_time()?;
                    let on_time_changed = new_on_time != state.on_time;
                    let off_wait_time_changed = new_off_wait_time != state.off_wait_time;
                    state.on_time = new_on_time;
                    state.off_wait_time = new_off_wait_time;
                    if on_time_changed || off_wait_time_changed {
                        if on_time_changed {
                            ctx.notify_own_attr_changed(AttributeId::OnTime as _);
                        }
                        if off_wait_time_changed {
                            ctx.notify_own_attr_changed(AttributeId::OffWaitTime as _);
                        }
                    }
                    self.set_on(state, false, false, &ctx);
                }

                // If the values of the OnTime and OffWaitTime attributes are both not equal to 0xFFFF, the server
                // SHALL then update these attributes every 1/10th second until both the OnTime and OffWaitTime
                // attributes are equal to 0, as follows:
                if state.on_time == 0xFFFF && state.off_wait_time == 0xFFFF {
                    return Ok(());
                }

                self.state_change_signal
                    .signal(OnOffCommand::OnWithTimedOff);

                Ok(())
            }),
        }
    }
}

pub trait OnOffHooks: MaybeSendSync {
    const CLUSTER: Cluster<'static>;

    /// The initial value of the `OnOff` attribute, used until the handler has
    /// persisted one.
    const ON_OFF: bool = false;

    /// The initial value of the `StartUpOnOff` attribute (`None` = null).
    const START_UP_ON_OFF: Option<StartUpOnOffEnum> = None;

    /// How long the `OnOff` state has to stay unchanged before the handler
    /// persists it, in milliseconds. Bounds the flash writes caused by rapid
    /// switching, at the cost of losing the last change on a power loss within
    /// this window.
    const PERSIST_DELAY_MS: u32 = 3000;

    // todo should we allow this to return an error? If so, we'd need to know if the state has changed even if error occurs.
    // todo make `async`
    /// Switch the device on or off.
    ///
    /// The handler owns and persists the `OnOff` attribute. On startup, it calls
    /// this method with the restored state.
    fn set_on_off(&self, on: bool);

    fn handle_off_with_effect(
        &self,
        effect: EffectVariantEnum,
    ) -> impl Future<Output = ()> + MaybeSend;

    /// Background task for out-of-band notifications to the handler.
    ///
    /// This future MUST NOT return. Implementers should either loop forever or await
    /// core::future::pending::<()>(), so the SDK's task does not observe a completed future.
    ///
    /// # Panics
    /// The SDK will panic if this method returns.
    fn run<F: Fn(OutOfBandMessage) + MaybeSend>(
        &self,
        _notify: F,
    ) -> impl Future<Output = ()> + MaybeSend {
        core::future::pending::<()>()
    }
}

impl<T> OnOffHooks for &T
where
    T: OnOffHooks,
{
    const CLUSTER: Cluster<'static> = T::CLUSTER;

    const ON_OFF: bool = T::ON_OFF;

    const START_UP_ON_OFF: Option<StartUpOnOffEnum> = T::START_UP_ON_OFF;

    const PERSIST_DELAY_MS: u32 = T::PERSIST_DELAY_MS;

    fn set_on_off(&self, on: bool) {
        (*self).set_on_off(on)
    }

    fn handle_off_with_effect(&self, effect: EffectVariantEnum) -> impl Future<Output = ()> {
        (*self).handle_off_with_effect(effect)
    }

    fn run<F: Fn(OutOfBandMessage) + MaybeSend>(&self, notify: F) -> impl Future<Output = ()> {
        (*self).run(notify)
    }
}

/// This is a phantom type for when the OnOff cluster is not coupled with a LevelControl cluster.
/// This type should only be used for annotations and not for actual LevelControl functionality.
/// All methods will panic.
pub struct NoLevelControl;

impl LevelControlHooks for NoLevelControl {
    const MIN_LEVEL: u8 = 1;
    const MAX_LEVEL: u8 = 1;
    const FASTEST_RATE: u8 = 1;
    const CLUSTER: Cluster<'static> = level_control::FULL_CLUSTER;

    fn set_device_level(&self, _: u8) -> Result<Option<u8>, ()> {
        panic!("NoLevelControl: set_device_level called unexpectedly - this phantom type should not be used for LevelControl functionality")
    }
}

/// Scenes Management integration for the OnOff cluster. The only
/// scenable attribute is `OnOff`; apply routes through `set_on` /
/// `set_off` rather than an attribute write.
impl<H, LH> SceneClusterHandler for OnOffHandler<'_, H, LH>
where
    H: OnOffHooks,
    LH: LevelControlHooks,
{
    const CLUSTER_ID: ClusterId = FULL_CLUSTER.id;

    fn endpoint_id(&self) -> EndptId {
        self.endpoint_id
    }

    fn is_scenable_attribute(attribute_id: AttrId) -> bool {
        attribute_id == AttributeId::OnOff as AttrId
    }

    fn capture<P: TLVBuilderParent>(
        &self,
        avp_array: AttributeValuePairStructArrayBuilder<P>,
    ) -> Result<AttributeValuePairStructArrayBuilder<P>, Error> {
        let v = self.on_off();
        avp_array.push_u8(AttributeId::OnOff as AttrId, v as u8)
    }

    async fn apply<C: HandlerContext>(
        &self,
        ctx: &C,
        avp_list: &TLVArray<'_, AttributeValuePairStruct<'_>>,
        _transition_time_ms: u32,
    ) -> Result<(), Error> {
        for avp in avp_list.iter() {
            let avp = avp?;
            if avp.attribute_id()? != AttributeId::OnOff as AttrId {
                continue;
            }
            let Some(value) = avp.value_unsigned_8()? else {
                continue;
            };
            // OnOff scene apply is a discrete transition (no per-scene
            // fade), so mutate inline via `set_on` / `set_off` rather
            // than the deferred `state_change_signal` path — Scenes
            // then calls `remember_current` to restore `SceneValid` in
            // the same await. `level_control_initiated=true` suppresses
            // OnOff↔LC coupling, since the scene blob carries its own
            // `CurrentLevel` AVP that LevelControl applies directly;
            // `scene_apply=true` suppresses drift-invalidation.
            self.with_state(|state| {
                if value != 0 {
                    self.set_on(state, true, true, ctx);
                } else {
                    self.set_off(state, true, true, ctx);
                }
            });
            return Ok(());
        }
        Ok(())
    }
}

pub mod test {

    use crate::dm::clusters::app::on_off::{EffectVariantEnum, OnOffHooks, OutOfBandMessage};
    use crate::dm::clusters::decl::on_off as on_off_cluster;
    use crate::dm::clusters::decl::on_off::Feature;
    use crate::dm::Cluster;
    use crate::utils::cell::RefCell;
    use crate::utils::sync::blocking::Mutex;
    use crate::utils::sync::MaybeSend;
    use crate::utils::timers::{Duration, Timer};
    use crate::with;

    struct TestOnOffState {
        on_off: bool,
    }

    impl TestOnOffState {
        const fn new() -> Self {
            Self { on_off: false }
        }
    }

    /// This is a basic implementation of the OnOff device logic, an implementer of OnOffHooks, used for testing.
    // TODO:
    // #[derive(Clone, Debug)]
    // #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct TestOnOffDeviceLogic {
        state: Mutex<RefCell<TestOnOffState>>,
        toggle_periodically: bool,
    }

    impl TestOnOffDeviceLogic {
        pub const fn new(toggle_periodically: bool) -> Self {
            Self {
                state: Mutex::new(RefCell::new(TestOnOffState::new())),
                toggle_periodically,
            }
        }

        /// Whether the (simulated) device is on.
        pub fn is_on(&self) -> bool {
            self.state.lock(|state| state.borrow().on_off)
        }
    }

    impl OnOffHooks for TestOnOffDeviceLogic {
        // The On/Off Light device type (Matter Device Library) requires
        // the `LT` (Lighting) feature on the OnOff cluster, which gates the
        // `GlobalSceneControl`/`OnTime`/`OffWaitTime`/`StartUpOnOff` attributes
        // and the `OffWithEffect`/`OnWithRecallGlobalScene`/`OnWithTimedOff`
        // commands. The library `OnOffHandler` already implements all of
        // these — we just opt in via the cluster metadata. Matches the
        // FeatureMap conformance check in `TC_DeviceConformance::test_TC_IDM_10_5`.
        const CLUSTER: Cluster<'static> = on_off_cluster::FULL_CLUSTER
            .with_revision(6)
            .with_features(Feature::LIGHTING.bits())
            .with_attrs(with!(
                required;
                on_off_cluster::AttributeId::OnOff
                    | on_off_cluster::AttributeId::GlobalSceneControl
                    | on_off_cluster::AttributeId::OnTime
                    | on_off_cluster::AttributeId::OffWaitTime
                    | on_off_cluster::AttributeId::StartUpOnOff
            ))
            .with_cmds(with!(
                on_off_cluster::CommandId::Off
                    | on_off_cluster::CommandId::On
                    | on_off_cluster::CommandId::Toggle
                    | on_off_cluster::CommandId::OffWithEffect
                    | on_off_cluster::CommandId::OnWithRecallGlobalScene
                    | on_off_cluster::CommandId::OnWithTimedOff
            ));

        // Tests restart the device right after a change, so persist at once.
        const PERSIST_DELAY_MS: u32 = 0;

        fn set_on_off(&self, on: bool) {
            self.state.lock(|state| state.borrow_mut().on_off = on);
        }

        async fn handle_off_with_effect(&self, _effect: EffectVariantEnum) {
            // no effect
        }

        async fn run<F: Fn(OutOfBandMessage) + MaybeSend>(&self, notify: F) {
            if self.toggle_periodically {
                loop {
                    // In a real example we wait for physical interaction.
                    Timer::after(Duration::from_secs(5)).await;
                    info!("Emulation: out of band toggle request");
                    notify(OutOfBandMessage::Toggle);
                }
            } else {
                core::future::pending::<()>().await
            }
        }
    }
}
