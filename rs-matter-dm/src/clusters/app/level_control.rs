/*
 *
 *    Copyright (c) 2025-2027 Project CHIP Authors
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

//! Implementation of the Matter Level Control cluster.
//!
//! This module provides the core logic and state management for the LevelControl cluster as defined by the Matter specification v1.3.
//! It handles commands and attributes related to device level control, such as dimming lights or adjusting motor positions.
//! The implementation supports asynchronous transitions, step and move operations, and integration with the OnOff cluster.
//!
//! Key features:
//! - Validates cluster configuration and feature dependencies.
//! - Manages level transitions with optional timing and rate control.
//! - Supports quiet reporting of attribute changes according to specification rules.
//! - Provides hooks for device-specific logic via the `LevelControlHooks` trait.
//! - Designed for extensibility and integration with other clusters (e.g., OnOff).

use core::future::{pending, Future};
use core::ops::Mul;
use core::pin::pin;

use crate::dm::clusters::app::deferred_persist::DeferredPersist;
use crate::dm::clusters::app::on_off::{OnOffHooks, FULL_CLUSTER as ON_OFF_FULL_CLUSTER};
use crate::dm::clusters::app::{level_control, on_off::OnOffHandler};
pub use crate::dm::clusters::decl::level_control::*;
use crate::dm::clusters::decl::scenes_management::{
    AttributeValuePairStruct, AttributeValuePairStructArrayBuilder,
};
use crate::dm::clusters::scenes::{
    AttributeValuePairPush as _, SceneClusterHandler, SceneInvalidator,
};
use crate::dm::{
    AttrId, Cluster, ClusterId, Dataver, DmError, EndptId, HandlerContext, InvokeContext,
    LifecycleOp, ReadContext, RunError, WriteContext,
};
use crate::im::ImStatusErrorCode;
use crate::persist::{KvBlobStoreAccess, Persist, PersistError};
use crate::tlv::{FromTLV, Nullable, TLVArray, TLVBuilderParent, ToTLV};
use crate::utils::futures::{select3, select4, Either3, Either4};
use crate::utils::sync::blocking::{CellMutex, Mutex};
use crate::utils::sync::{MaybeSend, MaybeSendSync, Signal};
use crate::utils::timers::{Duration, Instant, Timer};

/// Messages passed to the `notify` closure in `LevelControlHooks::run()` method.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum OutOfBandMessage {
    /// Indicates to the handler that the value of the current level has change and it should update the Matter state accordingly.
    /// Takes the new value of the CurrentLevel.
    Update(u8),
    /// Initiates a MoveToLevel command.
    /// This will change the state of the device if and when appropriate according to Matter logic.
    /// See Matter Application Clusters specification.
    MoveToLevel {
        with_on_off: bool,
        level: u8,
        transition_time: Option<u16>,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    },
    /// Initiates a Move command.
    /// This will change the state of the device if and when appropriate according to Matter logic.
    /// See Matter Application Clusters specification.
    Move {
        with_on_off: bool,
        move_mode: MoveModeEnum,
        rate: Option<u8>,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    },
    /// Initiates a Step command.
    /// This will change the state of the device if and when appropriate according to Matter logic.
    /// See Matter Application Clusters specification.
    Step {
        with_on_off: bool,
        step_mode: StepModeEnum,
        step_size: u8,
        transition_time: Option<u16>,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    },
    /// Stop any running LevelControl transitions.
    Stop,
}

enum Task {
    MoveToLevel {
        with_on_off: bool,
        target: u8,
        transition_time: u16,
        /// When `true`, the transition was queued by a scene recall;
        /// `set_level` skips `notify_scenable_changed` so `SceneValid`
        /// is preserved.
        scene_apply: bool,
    },
    Move {
        with_on_off: bool,
        move_mode: MoveModeEnum,
        event_duration: Duration,
    },
    Stop,
    OnOffStateChange {
        on: bool,
    },
}

/// The attributes the handler persists under its KV key.
#[derive(Debug, Clone, PartialEq, Eq, FromTLV, ToTLV)]
struct PersistedAttrs {
    current_level: Nullable<u8>,
    on_level: Nullable<u8>,
    options: OptionsBitmap,
    on_off_transition_time: u16,
    on_transition_time: Nullable<u16>,
    off_transition_time: Nullable<u16>,
    default_move_rate: Nullable<u8>,
    start_up_current_level: Nullable<u8>,
}

struct LevelControlState {
    on_level: Nullable<u8>,
    options: OptionsBitmap,
    remaining_time: u16,
    on_off_transition_time: u16,
    on_transition_time: Nullable<u16>,
    off_transition_time: Nullable<u16>,
    default_move_rate: Nullable<u8>,
    start_up_current_level: Nullable<u8>,
    previous_current_level: Option<u8>,
    last_current_level_notification: Instant,
}

impl LevelControlState {
    /// The state with the initial attribute values supplied by the hooks.
    fn new<H: LevelControlHooks>() -> Self {
        Self {
            on_level: H::ON_LEVEL.into(),
            options: H::OPTIONS,
            remaining_time: 0,
            on_off_transition_time: H::ON_OFF_TRANSITION_TIME,
            on_transition_time: H::ON_TRANSITION_TIME.into(),
            off_transition_time: H::OFF_TRANSITION_TIME.into(),
            default_move_rate: H::DEFAULT_MOVE_RATE.into(),
            start_up_current_level: H::START_UP_CURRENT_LEVEL.into(),
            previous_current_level: None,
            last_current_level_notification: Instant::from_millis(0),
        }
    }

    /// The current values of the persisted attributes.
    fn persisted(&self, current_level: Option<u8>) -> PersistedAttrs {
        PersistedAttrs {
            current_level: current_level.into(),
            on_level: self.on_level.clone(),
            options: self.options,
            on_off_transition_time: self.on_off_transition_time,
            on_transition_time: self.on_transition_time.clone(),
            off_transition_time: self.off_transition_time.clone(),
            default_move_rate: self.default_move_rate.clone(),
            start_up_current_level: self.start_up_current_level.clone(),
        }
    }

    /// Take over the persisted configuration attributes (`CurrentLevel` is kept
    /// by the handler outside of this state).
    fn set_persisted(&mut self, persisted: PersistedAttrs) {
        self.on_level = persisted.on_level;
        self.options = persisted.options;
        self.on_off_transition_time = persisted.on_off_transition_time;
        self.on_transition_time = persisted.on_transition_time;
        self.off_transition_time = persisted.off_transition_time;
        self.default_move_rate = persisted.default_move_rate;
        self.start_up_current_level = persisted.start_up_current_level;
    }

    /// Updates the RemainingTime attribute and returns true if a Matter notification is required.
    /// Matter notifications, reporting changes to this attribute, are only required under specific conditions.
    ///
    /// # Arguments
    /// - `remaining_time` - The new remaining time.
    /// - `is_start_of_transition` - Indicates if this is the start of a transition.
    fn write_remaining_time_quietly(
        &mut self,
        remaining_time: Duration,
        is_start_of_transition: bool,
    ) -> bool {
        let remaining_time_ds = remaining_time.as_millis().div_ceil(100) as u16;

        // RemainingTime Quiet report conditions:
        // - When it changes to 0, or
        // - When it changes from 0 to any value higher than 10, or
        // - When it changes, with a delta larger than 10, caused by the invoke of a command.
        let previous_remaining_time = self.remaining_time;
        let changed_to_zero = remaining_time_ds == 0 && previous_remaining_time != 0;
        let changed_from_zero_gt_10 = previous_remaining_time == 0 && remaining_time_ds > 10;
        let changed_by_gt_10 =
            remaining_time_ds.abs_diff(previous_remaining_time) > 10 && is_start_of_transition;

        self.remaining_time = remaining_time_ds;

        changed_to_zero || changed_from_zero_gt_10 || changed_by_gt_10
    }
}

/// Implementation of the LevelControlHandler, providing functionality for the Matter Level Control cluster.
///
/// # Type Parameters
/// - `'a`: Lifetime for references held by the cluster.
/// - `H`: Handler implementing the LevelControlHooks trait, providing cluster-specific configuration and logic.
/// - `OH` : Handler implementing the OnOffHooks trait.
///
/// # Constants
/// - `MAXIMUM_LEVEL`: The maximum allowed level value (254).
///
/// # Panics
/// - Initialisation panics if the cluster configuration is invalid or required attributes/commands are missing.
///
/// # Notes
/// - This implementation follows version 1.3 of the Matter specification.
// TODO:
// #[derive(Clone, Debug)]
// #[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct LevelControlHandler<'a, H: LevelControlHooks, OH: OnOffHooks> {
    dataver: Dataver,
    endpoint_id: EndptId,
    hooks: H,
    on_off_handler: CellMutex<Option<&'a OnOffHandler<'a, OH, H>>>,
    /// See [`OnOffHandler::with_scene_invalidator`] — same role, fired
    /// when `CurrentLevel` mutates.
    scene_invalidator: CellMutex<Option<&'a dyn SceneInvalidator>>,
    kv_key: u16,
    /// The `CurrentLevel` attribute. Kept apart from `state`, as it is read
    /// while `state` might be locked.
    current_level: CellMutex<Option<u8>>,
    persist: DeferredPersist,
    state: Mutex<LevelControlState>,
    task_signal: Signal<Option<Task>>,
}

impl<H: LevelControlHooks> LevelControlHandler<'_, H, NoOnOff> {
    /// Creates a new `LevelControlHandler` with the given hooks which is **not** coupled to an OnOff cluster.
    ///
    /// NOTE: This constructor automatically calls `init` with no coupled `OnOff` handler.
    ///
    /// # Arguments
    /// - `kv_key` - The KV store key under which the handler persists its attributes; see [`LevelControlHandler::new`].
    /// - `hooks` - A reference to the struct implementing the device-specific level control logic.
    pub fn new_standalone(dataver: Dataver, endpoint_id: EndptId, kv_key: u16, hooks: H) -> Self {
        let this = Self::new(dataver, endpoint_id, kv_key, hooks);

        this.init(None);

        this
    }
}

impl<'a, H: LevelControlHooks, OH: OnOffHooks> LevelControlHandler<'a, H, OH> {
    const MAXIMUM_LEVEL: u8 = 254;

    /// Creates a new `LevelControlHandler` with the given hooks.
    ///
    /// # Arguments
    /// - `kv_key` - The KV store key under which the handler persists the attributes
    ///   it owns (`CurrentLevel`, `OnLevel`, `Options`, the transition times,
    ///   `DefaultMoveRate` and `StartUpCurrentLevel`). Must be unique across everything stored in the KV
    ///   store, e.g. a key in the vendor range starting at [`crate::persist::VENDOR_KEYS_START`].
    /// - `hooks` - A reference to the struct implementing the device-specific level control logic.
    ///
    /// # Usage
    /// - Initialise and optionally couple with an OnOff handler via `init`.
    pub fn new(dataver: Dataver, endpoint_id: EndptId, kv_key: u16, hooks: H) -> Self {
        Self {
            dataver,
            endpoint_id,
            hooks,
            on_off_handler: CellMutex::new(None),
            scene_invalidator: CellMutex::new(None),
            kv_key,
            current_level: CellMutex::new(H::CURRENT_LEVEL),
            persist: DeferredPersist::new(),
            state: Mutex::new(LevelControlState::new::<H>()),
            task_signal: Signal::new(None),
        }
    }

    /// Attach a [`SceneInvalidator`] — typically the
    /// [`crate::dm::clusters::scenes::ScenesState`] backing Scenes
    /// Management on the same endpoint — so command-driven
    /// `CurrentLevel` mutations flip `SceneValid → false` for any
    /// recalled scene. No-op when unset.
    pub fn with_scene_invalidator(self, invalidator: &'a dyn SceneInvalidator) -> Self {
        self.scene_invalidator.lock(|s| *s = Some(invalidator));
        self
    }

    fn notify_scenable_changed(&self) {
        if let Some(inv) = self.scene_invalidator.lock(|invalidator| *invalidator) {
            inv.scenable_attribute_changed(self.endpoint_id);
        }
    }

    /// Checks that the cluster is correctly configured, including required attributes, commands, and feature dependencies.
    ///
    /// # Panics
    ///
    /// panics with error message if the `state`'s `CLUSTER` is misconfigured.
    fn validate(&self) {
        if H::CLUSTER.revision != 6 {
            panic!(
                "LevelControl validation: incorrect version number: expected 6 got {}",
                H::CLUSTER.revision
            );
        }

        // Check for mandatory attributes
        if H::CLUSTER
            .attribute(AttributeId::CurrentLevel as _)
            .is_none()
            || H::CLUSTER.attribute(AttributeId::OnLevel as _).is_none()
            || H::CLUSTER.attribute(AttributeId::Options as _).is_none()
        {
            panic!("LevelControl validation: missing required attributes: CurrentLevel, OnLevel, or Options");
        }

        // Check for mandatory commands
        if H::CLUSTER.command(CommandId::MoveToLevel as _).is_none()
            || H::CLUSTER.command(CommandId::Move as _).is_none()
            || H::CLUSTER.command(CommandId::Step as _).is_none()
            || H::CLUSTER.command(CommandId::Stop as _).is_none()
            || H::CLUSTER
                .command(CommandId::MoveToLevelWithOnOff as _)
                .is_none()
            || H::CLUSTER.command(CommandId::MoveWithOnOff as _).is_none()
            || H::CLUSTER.command(CommandId::StepWithOnOff as _).is_none()
            || H::CLUSTER.command(CommandId::StopWithOnOff as _).is_none()
        {
            panic!("LevelControl validation: missing required commands: MoveToLevel, Move, Step, Stop, MoveToLevelWithOnOff, MoveWithOnOff, StepWithOnOff or StopWithOnOff");
        }

        // If the ON_OFF feature in enabled, check that an OnOff cluster is coupled.
        if H::CLUSTER.feature_map & level_control::Feature::ON_OFF.bits() != 0 {
            // Ideally we should confirm that they are on the same endpoint.
            if self.on_off_handler.lock(|h| *h).is_none() {
                panic!("LevelControl validation: a reference to the OnOff cluster must be set when the ON_OFF feature is enabled");
            }
        }

        if H::MAX_LEVEL > Self::MAXIMUM_LEVEL {
            panic!(
                "LevelControl validation: the MAX_LEVEL cannot be higher than {}",
                Self::MAXIMUM_LEVEL
            );
        }

        if H::CLUSTER.feature_map & level_control::Feature::LIGHTING.bits() != 0 {
            // From the spec
            // A value of 0x00 SHALL NOT be used.
            // A value of 0x01 SHALL indicate the minimum level that can be attained on a device.
            // A value of 0xFE SHALL indicate the maximum level that can be attained on a device.
            if H::MIN_LEVEL == 0 {
                panic!("LevelControl validation: MIN_LEVEL cannot be 0 when the LIGHTING feature is enabled");
            }

            // Check for required attributes when using this feature
            if H::CLUSTER
                .attribute(AttributeId::RemainingTime as _)
                .is_none()
                || H::CLUSTER
                    .attribute(AttributeId::StartUpCurrentLevel as _)
                    .is_none()
            {
                panic!("LevelControl validation: the RemainingTime and StartUpCurrentLevel attributes are required by the LIGHTING feature");
            }
        }
    }

    /// Wire the coupled OnOff handler and validate the handler setup.
    ///
    /// The persisted `CurrentLevel` and the `StartUpCurrentLevel` behaviour are
    /// applied later, on [`LifecycleOp::Startup`].
    ///
    /// # Parameters
    /// *on_off_handler: the OnOffHandler instance coupled with this LevelControlHandler, i.e. the OnOff cluster on the same endpoint. This should be set if the OnOff feature is set.
    ///
    /// # Panics
    ///
    /// panics if the `state`'s `CLUSTER` is misconfigured.
    pub fn init(&self, on_off_handler: Option<&'a OnOffHandler<'a, OH, H>>) {
        // Wire any coupled clusters
        self.on_off_handler.lock(|h| *h = on_off_handler);

        self.validate();
    }

    /// Restore the attributes persisted under the handler's KV key, if any.
    fn load_persisted(&self, kv: impl KvBlobStoreAccess) -> Result<(), PersistError> {
        if let Some(persisted) = Persist::new(kv).load_tlv::<PersistedAttrs>(self.kv_key)? {
            self.current_level
                .lock(|level| *level = persisted.current_level.clone().into_option());
            self.with_state(|state| state.set_persisted(persisted));
        }

        Ok(())
    }

    /// The `CurrentLevel` attribute.
    fn current_level(&self) -> Option<u8> {
        self.current_level.lock(|level| *level)
    }

    /// Record a new `CurrentLevel` value, to be persisted once it settles.
    fn set_current_level(&self, level: Option<u8>) {
        if self
            .current_level
            .lock(|current| core::mem::replace(current, level))
            != level
        {
            self.persist.mark_dirty();
        }
    }

    /// Save the persisted attributes now.
    fn save(&self, kv: impl KvBlobStoreAccess) -> Result<(), PersistError> {
        self.persist.clear();

        let persisted = self.with_state(|state| state.persisted(self.current_level()));

        Persist::new(kv).store_tlv(self.kv_key, persisted)
    }

    /// Apply the `StartUpCurrentLevel` attribute and set the device to the
    /// resulting (or restored) level.
    fn startup(&self) {
        // StartUpCurrentLevel Attribute
        // This attribute SHALL indicate the desired startup level for a device when it is supplied with power
        // and this level SHALL be reflected in the CurrentLevel attribute. The values of the
        // StartUpCurrentLevel attribute are listed below:
        // | Value        | Action on power up |
        // |--------------| -------------------|
        // | 0            | Set the CurrentLevel attribute to the minimum value permitted on the device |
        // | null         | Set the CurrentLevel attribute to its previous value |
        // | other values | Set the CurrentLevel attribute to this value |
        // todo: Implement checking the reason for reboot.
        // This behavior does not apply to reboots associated with OTA. After an OTA restart, the CurrentLevel
        // attribute SHALL return to its value prior to the restart.

        let level = match self
            .with_state(|state| state.start_up_current_level.clone())
            .into_option()
        {
            // The spec fails to mention the need for this bounding.
            Some(level) => Some(level.clamp(H::MIN_LEVEL, H::MAX_LEVEL)),
            None => self.current_level(),
        };

        // Put the device at the (restored) level the `CurrentLevel` attribute represents.
        // If this fails, the attribute keeps its previous value.
        if let Some(level) = level {
            match self.hooks.set_device_level(level) {
                Ok(current_level) => self.set_current_level(current_level),
                Err(_) => error!("Failed to set the device to the startup level."),
            }
        }
    }

    /// Stop any transition, reset the configuration attributes to their initial
    /// values and remove the persisted attributes. The device keeps its current level.
    fn factory_reset(&self, ctx: impl HandlerContext) -> Result<(), DmError> {
        self.task_signal.signal(Task::Stop);
        self.persist.clear();

        self.with_state(|state| *state = LevelControlState::new::<H>());

        ctx.notify_cluster_changed(self.endpoint_id, Self::CLUSTER.id);

        Ok(Persist::new(ctx.kv()).remove(self.kv_key)?)
    }

    /// Adapt the handler instance to the generic `rs-matter` `Handler` trait
    pub const fn adapt(self) -> HandlerAdaptor<Self> {
        HandlerAdaptor(self)
    }

    /// Update the persisted attributes with `f`, save them and only then
    /// commit them, so that a failed save fails the write.
    fn write_persisted<F>(&self, ctx: impl WriteContext, f: F) -> Result<(), DmError>
    where
        F: FnOnce(&mut PersistedAttrs),
    {
        let mut persisted = self.with_state(|state| state.persisted(self.current_level()));
        f(&mut persisted);

        Persist::new(ctx.kv()).store_tlv(self.kv_key, &persisted)?;
        self.persist.clear();

        self.with_state_notify(ctx, |state| state.set_persisted(persisted));

        Ok(())
    }

    /// Runs `f` with the state locked, so `f` must not call methods that lock it too.
    fn with_state<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut LevelControlState) -> R,
    {
        self.state.lock(f)
    }

    fn with_state_notify<F, R>(&self, ctx: impl WriteContext, f: F) -> R
    where
        F: FnOnce(&mut LevelControlState) -> R,
    {
        let result = self.with_state(f);

        ctx.notify_changed();

        result
    }

    /// Sets the CurrentLevel attribute.
    /// If `set_device` is true, this method sets the level of the device, via the `set_level` hook.
    /// This method calculates if a Matter notification is required according to the quiet reporting conditions described in the spec.
    ///
    /// # Arguments
    /// - `level` - The new current level.
    /// - `is_end_of_transition` - Indicates if this is the end of a transition.
    /// - `set_device` - Indicates if the state of the physical device should be changed.
    ///
    /// # Returns
    /// A tuple with the current level of the device, and a boolean signifying if a Matter notification is required.
    fn set_level(
        &self,
        state: &mut LevelControlState,
        level: u8,
        is_end_of_transition: bool,
        set_device: bool,
        scene_apply: bool,
    ) -> Result<(Option<u8>, bool), DmError> {
        // Store the previous current level before updating, for quiet reporting logic.
        state.previous_current_level = self.current_level();
        let current_level = match set_device {
            true => self
                .hooks
                .set_device_level(level)
                .map_err(|_| ImStatusErrorCode::Failure)?,
            false => Some(level),
        };
        self.set_current_level(current_level);
        // Scene-recall transitions move *toward* the recalled state,
        // so they must not invalidate `SceneValid` on intermediate
        // steps. Scenes restores the bit after `apply` returns.
        if !scene_apply {
            self.notify_scenable_changed();
        }
        let last_notification = Instant::now() - state.last_current_level_notification;

        // CurrentLevel Quiet report conditions:
        // - At most once per second, or
        // - At the end of the movement/transition, or
        // - When it changes from null to any other value and vice versa.
        if last_notification.ge(&Duration::from_secs(1))
            || is_end_of_transition
            || state.previous_current_level.is_none()
            || current_level.is_none()
        {
            state.last_current_level_notification = Instant::now();
            return Ok((current_level, true));
        }

        Ok((current_level, false))
    }

    /// Checks if a command should proceed beyond the Options processing.
    /// Returns true if execution of the command should continue, false otherwise.
    //
    // From the spec
    // Command execution SHALL NOT continue beyond the Options processing if all of these criteria are true:
    // - The command is one of the ‘without On/Off’ commands: Move, Move to Level, Step, or Stop.
    // - The On/Off cluster exists on the same endpoint as this cluster.
    // - The OnOff attribute of the On/Off cluster, on this endpoint, is FALSE.
    // - The value of the ExecuteIfOff bit is 0.
    fn should_continue(
        &self,
        with_on_off: bool,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    ) -> Result<bool, DmError> {
        if with_on_off {
            return Ok(true);
        }

        let Some(on_off_handler) = self.on_off_handler.lock(|h| *h) else {
            // This should be sufficient to satisfy "The On/Off cluster exists on the same endpoint as this cluster"
            // if we can check the NODE configuration in validate.
            return Ok(true);
        };

        if on_off_handler.on_off() {
            return Ok(true);
        }

        // The OptionsMask and OptionsOverride fields SHALL both be present. Default values are provided
        // to interpret missing fields from legacy devices. A temporary Options bitmap SHALL be created from
        // the Options attribute, using the OptionsMask and OptionsOverride fields. Each bit of the temporary
        // Options bitmap SHALL be determined as follows:
        // Each bit in the Options attribute SHALL determine the corresponding bit in the temporary Options
        // bitmap, unless the OptionsMask field is present and has the corresponding bit set to 1, in which
        // case the corresponding bit in the OptionsOverride field SHALL determine the corresponding bit in
        // the temporary Options bitmap.
        if options_mask.contains(level_control::OptionsBitmap::EXECUTE_IF_OFF) {
            return Ok(options_override.contains(level_control::OptionsBitmap::EXECUTE_IF_OFF));
        }

        // TODO: Think if the whole method should instead be executed when the state lock is held
        Ok(self
            .with_state(|state| state.options)
            .contains(level_control::OptionsBitmap::EXECUTE_IF_OFF))
    }

    /// Handles asynchronous tasks for level transitions and moves.
    async fn task_manager(&self, ctx: impl HandlerContext, task: Task) {
        match task {
            Task::MoveToLevel {
                with_on_off,
                target,
                transition_time,
                scene_apply,
            } => {
                if let Err(e) = self
                    .move_to_level_transition(
                        ctx,
                        with_on_off,
                        target,
                        transition_time,
                        scene_apply,
                    )
                    .await
                {
                    error!("Task::MoveToLevel: {:?}", e);
                }
            }
            Task::Move {
                with_on_off,
                move_mode,
                event_duration,
            } => {
                if let Err(e) = self
                    .move_transition(ctx, with_on_off, move_mode, event_duration)
                    .await
                {
                    error!("Task::Move: {:?}", e);
                }
            }
            Task::Stop => (),
            Task::OnOffStateChange { on } => {
                if let Err(e) = self.handle_on_off_state_change(ctx, on).await {
                    error!("Task::OnOffStateChange: {:?}", e);
                }
            }
        }
    }

    /// This method is called by an OnOff cluster that is coupled with this LevelControl cluster.
    /// This method updates the CurrentLevel of the device when the state of the OnOff cluster changes.
    pub(crate) fn coupled_on_off_cluster_on_off_state_change(&self, on: bool) {
        self.task_signal.signal(Task::OnOffStateChange { on });
    }

    // From the spec
    // ## On
    // Temporarily store CurrentLevel.
    // Set CurrentLevel to the minimum level allowed for the device.
    // Change CurrentLevel to OnLevel, or to the stored level if OnLevel is not defined, over the time period OnOffTransitionTime.
    // ## off
    // Temporarily store CurrentLevel.
    // Change CurrentLevel to the minimum level allowed for the device over the time period OnOffTransitionTime.
    // If OnLevel is not defined, set the CurrentLevel to the stored level.
    async fn handle_on_off_state_change(
        &self,
        ctx: impl HandlerContext,
        on: bool,
    ) -> Result<(), DmError> {
        info!("handle_on_off_state_change");

        let (target_level, transition_time, bitmap, temp_current_level) =
            self.with_state(|state| {
                let temp_current_level = self.current_level();

                // use of unwrap is justified since this will option is always valid.
                let bitmap = OptionsBitmap::from_bits(0).unwrap();

                let mut transition_time = state.on_off_transition_time;

                // OnOffTransitionTime Attribute
                // This attribute SHALL indicate the time taken to move to or from the target level when On or Off
                // commands are received by an On/Off cluster on the same endpoint.
                if on {
                    // OnOff-coupling driven: user toggled OnOff and
                    // LC follows. Not a scene apply.
                    let (level, should_notify) =
                        self.set_level(state, H::MIN_LEVEL, false, true, false)?;
                    if should_notify {
                        ctx.notify_attr_changed(
                            self.endpoint_id,
                            Self::CLUSTER.id,
                            AttributeId::CurrentLevel as _,
                        );
                    }
                    if level.is_none() {
                        Err(ImStatusErrorCode::Failure)?;
                    }

                    let target_level = match state.on_level.as_opt_ref() {
                        Some(on_level) => *on_level,
                        None => temp_current_level.ok_or(ImStatusErrorCode::Failure)?,
                    };

                    // OnTransitionTime Attribute
                    // This attribute SHALL indicate the time taken to move the current level from the minimum level to
                    // the maximum level when an On command is received by an On/Off cluster on the same endpoint.
                    // If this attribute is not implemented, or contains a null value, the
                    // OnOffTransitionTime SHALL be used instead.
                    if let Some(tt) = state.on_transition_time.as_opt_ref() {
                        transition_time = *tt;
                    }

                    Ok::<_, DmError>((target_level, transition_time, bitmap, temp_current_level))
                } else {
                    // OffTransitionTime Attribute
                    // This attribute SHALL indicate the time taken to move the current level from the maximum level to
                    // the minimum level when an Off command is received by an On/Off cluster on the same endpoint.
                    // If this attribute is not implemented, or contains a null value, the
                    // OnOffTransitionTime SHALL be used instead.
                    if let Some(tt) = state.off_transition_time.as_opt_ref() {
                        transition_time = *tt;
                    }

                    Ok((H::MIN_LEVEL, transition_time, bitmap, temp_current_level))
                }
            })?;

        // Only the move to the minimum level turns the light off. A light turned on at the
        // minimum level stays on
        self.move_to_level_blocking(
            &ctx,
            !on,
            target_level,
            Some(transition_time),
            bitmap,
            bitmap,
        )
        .await?;

        if !on {
            let restored = self.with_state(|state| {
                if state.on_level.is_none() {
                    self.set_current_level(temp_current_level);
                    true
                } else {
                    false
                }
            });
            if restored {
                // CurrentLevel was restored to the pre-Off stored value
                ctx.notify_attr_changed(
                    self.endpoint_id,
                    Self::CLUSTER.id,
                    AttributeId::CurrentLevel as _,
                );
            }
        }

        Ok(())
    }

    /// Updates the OnOff attribute of the coupled OnOff cluster based on the current level and command type.
    //
    // From the spec
    // When the level is reduced to its minimum the OnOff attribute is automatically turned to FALSE,
    // and when the level is increased above its minimum the OnOff attribute is automatically turned to TRUE.
    fn update_coupled_on_off(&self, current_level: u8, with_on_off: bool) -> Result<(), DmError> {
        // From the spec.
        // There are two sets of commands provided in the Level Control cluster. These are identical, except
        // that the first set (MoveToLevel, Move and Step commands) SHALL NOT affect the OnOff attribute,
        // whereas the second set ('with On/Off' variants) SHALL.
        if !with_on_off {
            return Ok(());
        }

        let new_on_off_value = current_level > H::MIN_LEVEL;

        // The `validate` method ensures that the on_off_handler is set if this function is called.
        if let Some(on_off) = self.on_off_handler.lock(|h| *h) {
            let current_on_off = on_off.on_off();
            if current_on_off != new_on_off_value {
                info!(
                    "Updating the OnOff cluster with on_off = {}",
                    new_on_off_value
                );
                on_off.coupled_cluster_set_on_off(new_on_off_value);
            }
        }

        Ok(())
    }

    // Helper method performing initial validation for the move-to-level command.
    // Used by move_to_level and move_to_level_blocking.
    // Return true if processing should continue. False otherwise.
    fn move_to_level_validation(
        &self,
        level: &mut u8,
        with_on_off: bool,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    ) -> Result<bool, DmError> {
        if *level > Self::MAXIMUM_LEVEL {
            return Err(ImStatusErrorCode::InvalidCommand.into());
        }

        if !self.should_continue(with_on_off, options_mask, options_override)? {
            return Ok(false);
        }

        if *level > H::MAX_LEVEL {
            *level = H::MAX_LEVEL;
            debug!("target level > MAX_LEVEL. level set to MAX_LEVEL")
        } else if *level < H::MIN_LEVEL {
            *level = H::MIN_LEVEL;
            debug!("target level < MIN_LEVEL. level set to MIN_LEVEL")
        }

        Ok(true)
    }

    /// Handles MoveToLevel commands, including validation, bounding, and transition logic.
    /// Note: This will try to update the OnOff cluster's OnOff attribute at the start and end of the transition.
    /// Note: If calling this from another Task, use the blocking version `move_to_level_blocking`, otherwise the calling Task will be halted.
    ///
    /// # Parameters
    ///
    /// * with_on_off: Is the LevelControl command calling this method one of the "WithOnOff" variant?
    /// * level: The target level to move to.
    /// * transition_time: The time for the transition in 1/10ts of a second.
    /// * options_mask: The options mask in the command attributes.
    /// * options_override: The options override in the command attributes.
    fn move_to_level(
        &self,
        with_on_off: bool,
        mut level: u8,
        transition_time: Option<u16>,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
        scene_apply: bool,
    ) -> Result<(), DmError> {
        if let Ok(false) =
            self.move_to_level_validation(&mut level, with_on_off, options_mask, options_override)
        {
            return Ok(());
        }

        info!(
            "setting level to {} with transition time {:?}",
            level, transition_time
        );

        // Stop any ongoing transitions and check if we happen to be where we need to be.
        // If so, there is nothing to do.
        self.task_signal.signal(Task::Stop);
        if self.current_level() == Some(level) {
            self.update_coupled_on_off(level, with_on_off)?;
            return Ok(());
        }

        let t_time = transition_time.unwrap_or(0);

        self.task_signal.signal(Task::MoveToLevel {
            with_on_off,
            target: level,
            transition_time: t_time,
            scene_apply,
        });

        Ok(())
    }

    // This version does not call Task::Stop. If we are called from another Task, we shouldn't stop it.
    /// Handles MoveToLevel commands, including validation, bounding, and transition logic.
    /// Note: This will try to update the OnOff cluster's OnOff attribute at the start and end of the transition.
    /// Note: This will block until the transition completes.
    ///
    /// # Parameters
    ///
    /// * with_on_off: Is the LevelControl command calling this method one of the "WithOnOff" variant?
    /// * level: The target level to move to.
    /// * transition_time: The time for the transition in 1/10ts of a second.
    /// * options_mask: The options mask in the command attributes.
    /// * options_override: The options override in the command attributes.
    async fn move_to_level_blocking(
        &self,
        ctx: impl HandlerContext,
        with_on_off: bool,
        mut level: u8,
        transition_time: Option<u16>,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    ) -> Result<(), DmError> {
        if let Ok(false) =
            self.move_to_level_validation(&mut level, with_on_off, options_mask, options_override)
        {
            return Ok(());
        }

        info!(
            "setting level to {} with transition time {:?}",
            level, transition_time
        );

        if self.current_level() == Some(level) {
            self.update_coupled_on_off(level, with_on_off)?;
            return Ok(());
        }

        let t_time = transition_time.unwrap_or(0);

        // Command-driven only — never reached from scene apply.
        self.move_to_level_transition(ctx, with_on_off, level, t_time, false)
            .await?;

        Ok(())
    }

    /// Asynchronously transitions the current level to a target level over a specified time.
    /// Note: This will try to update the OnOff cluster's OnOff attribute at the start and end of the transition.
    async fn move_to_level_transition(
        &self,
        ctx: impl HandlerContext,
        with_on_off: bool,
        target_level: u8,
        transition_time: u16,
        scene_apply: bool,
    ) -> Result<(), DmError> {
        let event_start_time = Instant::now();

        // A null `CurrentLevel` is nothing to move from.
        let mut current_level = match self.current_level() {
            Some(cl) => cl,
            None => return Err(ImStatusErrorCode::InvalidInState.into()),
        };

        let increasing = current_level < target_level;

        let steps = target_level.abs_diff(current_level);

        if steps == 0 {
            return Ok(());
        }

        let mut remaining_time = Duration::from_millis(transition_time as u64 * 100);
        let event_duration = Duration::from_millis_floor(remaining_time.as_millis() / steps as u64);

        let startup_latency = Instant::now() - event_start_time;
        loop {
            let event_start_time = Instant::now();

            if transition_time == 0 {
                current_level = target_level;
            } else {
                match increasing {
                    true => current_level += 1,
                    false => current_level -= 1,
                }
            }

            let is_transition_start = remaining_time.as_millis() == (transition_time as u64 * 100);
            let is_transition_end = current_level == target_level;

            debug!(
                "move_to_level_transition: Setting current level: {}",
                current_level
            );
            let (current_level, should_notify) = self.with_state(|state| {
                self.set_level(state, current_level, is_transition_end, true, scene_apply)
            })?;
            let current_level = match current_level {
                Some(level) => level,
                None => return Err(ImStatusErrorCode::Failure.into()),
            };

            if is_transition_start || is_transition_end {
                self.update_coupled_on_off(current_level, with_on_off)?;
            }

            if is_transition_end {
                // Always run the quiet write - it stores the new value as a
                // side effect, so short-circuiting it on `should_notify`
                // would leave `RemainingTime` stale.
                let remaining_time_reportable = self.with_state(|state| {
                    state
                        .write_remaining_time_quietly(Duration::from_millis(0), is_transition_start)
                });

                if should_notify {
                    ctx.notify_attr_changed(
                        self.endpoint_id,
                        Self::CLUSTER.id,
                        AttributeId::CurrentLevel as _,
                    );
                }

                // `RemainingTime` is Q-quality: reported only when the quiet
                // write says so (App Cluster spec), and against its OWN
                // attribute id - not `CurrentLevel`.
                if remaining_time_reportable {
                    ctx.notify_attr_changed(
                        self.endpoint_id,
                        Self::CLUSTER.id,
                        AttributeId::RemainingTime as _,
                    );
                }

                return Ok(());
            }

            match remaining_time > event_duration {
                true => remaining_time -= event_duration,
                false => {
                    warn!("remaining time is 0 before level reached target");
                    remaining_time = Duration::from_millis(0)
                }
            }

            let remaining_time_reportable = self.with_state(|state| {
                state.write_remaining_time_quietly(remaining_time, is_transition_start)
            });

            if should_notify {
                ctx.notify_attr_changed(
                    self.endpoint_id,
                    Self::CLUSTER.id,
                    AttributeId::CurrentLevel as _,
                );
            }

            if remaining_time_reportable {
                ctx.notify_attr_changed(
                    self.endpoint_id,
                    Self::CLUSTER.id,
                    AttributeId::RemainingTime as _,
                );
            }

            let latency = match is_transition_start {
                false => Instant::now() - event_start_time,
                true => (Instant::now() - event_start_time) + startup_latency,
            };
            match event_duration.checked_sub(latency) {
                Some(wait_time) => Timer::after(wait_time).await,
                None => warn!("no wait time. Consider dynamically adjusting the step size?"),
            }
        }
    }

    /// Handles Move commands, determining the rate and initiating transitions.
    fn move_command(
        &self,
        with_on_off: bool,
        move_mode: MoveModeEnum,
        rate: Option<u8>,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    ) -> Result<(), DmError> {
        // From the spec
        //
        // If the Rate field is null, then the value of the
        // DefaultMoveRate attribute SHALL be used if that attribute is supported and its value is not null. If
        // the Rate field is null and the DefaultMoveRate attribute is either not supported or set to null, then
        // the device SHOULD move as fast as it is able.
        let rate = match rate {
            // A rate of zero would be a move that never arrives: the units-per-second
            // rate is the divisor of the movement's step interval, so zero has no
            // meaningful interpretation. Rejected as an invalid command (per the
            // App Cluster spec's Move / MoveWithOnOff constraints; `TC-LVL-4.1`
            // step 4h asserts `INVALID_COMMAND`).
            Some(0) => return Err(ImStatusErrorCode::InvalidCommand.into()),
            Some(val) => val,
            None => match self.with_state(|state| state.default_move_rate.as_opt_ref().copied()) {
                Some(val) => val,
                None => H::FASTEST_RATE,
            },
        };

        // This will catch the case where H::FASTEST_RATE is 0.
        // The spec is not explicit about what should be done if this happens.
        // For now we error out if DefaultMoveRate is equal to 0 as this is invalid
        // until spec defines a behaviour.
        if rate == 0 {
            return Err(ImStatusErrorCode::InvalidCommand.into());
        }

        if !self.should_continue(with_on_off, options_mask, options_override)? {
            return Ok(());
        }

        // Exit if we are already at the limit in the direct of movement.
        if let Some(current_level) = self.current_level() {
            if (current_level == H::MIN_LEVEL && move_mode == MoveModeEnum::Down)
                || (current_level == H::MAX_LEVEL && move_mode == MoveModeEnum::Up)
            {
                return Ok(());
            }
        }

        let event_duration = Duration::from_hz(rate as u64);

        info!("moving with rate {}", rate);

        self.task_signal.signal(Task::Move {
            with_on_off,
            move_mode,
            event_duration,
        });

        Ok(())
    }

    /// Asynchronously moves the current level up or down at a specified rate.
    async fn move_transition(
        &self,
        ctx: impl HandlerContext,
        with_on_off: bool,
        move_mode: MoveModeEnum,
        event_duration: Duration,
    ) -> Result<(), DmError> {
        loop {
            let event_start_time = Instant::now();

            let current_level = match self.current_level() {
                Some(cl) => cl,
                None => return Err(ImStatusErrorCode::InvalidInState.into()),
            };

            let new_level = match move_mode {
                MoveModeEnum::Up => current_level.checked_add(1),
                MoveModeEnum::Down => current_level.checked_sub(1),
            };

            let new_level = match new_level {
                Some(nl) => nl,
                None => return Ok(()),
            };

            // If we start at min and go up, we need to update the onoff cluster immediately in case this method is halted.
            if current_level == H::MIN_LEVEL && new_level > H::MIN_LEVEL {
                self.update_coupled_on_off(new_level, with_on_off)?;
            }

            let is_end_of_transition = (new_level == H::MAX_LEVEL) || (new_level == H::MIN_LEVEL);

            // `Move` command path is command-driven only — no scene
            // recall queues a `Move` task.
            let (new_level, should_notify) = self.with_state(|state| {
                self.set_level(state, new_level, is_end_of_transition, true, false)
            })?;
            if should_notify {
                ctx.notify_attr_changed(
                    self.endpoint_id,
                    Self::CLUSTER.id,
                    AttributeId::CurrentLevel as _,
                );
            }
            let new_level = match new_level {
                Some(level) => level,
                None => return Err(ImStatusErrorCode::Failure.into()),
            };

            if is_end_of_transition {
                self.update_coupled_on_off(new_level, with_on_off)?;
                return Ok(());
            }

            let latency = Instant::now() - event_start_time;
            match event_duration.checked_sub(latency) {
                Some(wait_time) => Timer::after(wait_time).await,
                None => warn!("no wait time. Consider dynamically adjusting the step size?"),
            }
        }
    }

    /// Handles Step commands, adjusting the level by a step size and managing transition time proportionally.
    fn step(
        &self,
        with_on_off: bool,
        step_mode: StepModeEnum,
        step_size: u8,
        transition_time: Option<u16>,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    ) -> Result<(), DmError> {
        // From the spec
        //
        // if the StepSize field has a value of zero, the command has no effect and
        // a response SHALL be returned with the status code set to INVALID_COMMAND.
        if step_size == 0 {
            return Err(ImStatusErrorCode::InvalidCommand.into());
        }

        if !self.should_continue(with_on_off, options_mask, options_override)? {
            return Ok(());
        }

        let current_level = match self.current_level() {
            Some(val) => val,
            None => return Err(ImStatusErrorCode::InvalidInState.into()),
        };

        let new_level = match step_mode {
            StepModeEnum::Up => current_level.saturating_add(step_size).min(H::MAX_LEVEL),
            StepModeEnum::Down => current_level.saturating_sub(step_size).max(H::MIN_LEVEL),
        };

        // From the spec. Effect on Receipt
        // Increase/Decrease CurrentLevel by StepSize units, or until
        // it reaches the maximum/minimum level allowed for the
        // device if this reached in the process. In the latter
        // case, the transition time SHALL be
        // proportionally reduced.
        let transition_time = match transition_time {
            Some(val) => {
                if current_level.abs_diff(new_level) != step_size {
                    let new_step_size = current_level.abs_diff(new_level);
                    val.mul(new_step_size as u16).div_euclid(step_size as u16)
                } else {
                    val
                }
            }
            None => 0,
        };

        // This will run some extra unnecessary checks, they will all pass, but benefits
        // of code reuse and a single source of truth for this logic outweigh the minor
        // performance cost of a few extra checks.
        self.move_to_level(
            with_on_off,
            new_level,
            Some(transition_time),
            options_mask,
            options_override,
            false,
        )
    }

    /// Stops any ongoing transitions and resets the remaining time.
    fn stop(
        &self,
        ctx: impl HandlerContext,
        with_on_off: bool,
        options_mask: OptionsBitmap,
        options_override: OptionsBitmap,
    ) -> Result<(), DmError> {
        if !self.should_continue(with_on_off, options_mask, options_override)? {
            return Ok(());
        }
        self.task_signal.signal(Task::Stop);
        if self
            .with_state(|state| state.write_remaining_time_quietly(Duration::from_millis(0), false))
        {
            ctx.notify_attr_changed(
                self.endpoint_id,
                Self::CLUSTER.id,
                AttributeId::RemainingTime as _,
            );
        }

        Ok(())
    }

    fn handle_out_of_band_message(&self, ctx: impl HandlerContext, message: OutOfBandMessage) {
        match message {
            OutOfBandMessage::Update(current_level) => {
                self.task_signal.signal(Task::Stop);

                // OOB "device level changed under us" — genuine
                // drift, never a scene apply.
                self.with_state(|state| {
                    match self.set_level(state, current_level, true, false, false) {
                        Ok((_, should_notify)) => {
                            let remaining_time_reportable = state
                                .write_remaining_time_quietly(Duration::from_millis(0), false);

                            if should_notify {
                                ctx.notify_attr_changed(
                                    self.endpoint_id,
                                    Self::CLUSTER.id,
                                    AttributeId::CurrentLevel as _,
                                );
                            }

                            if remaining_time_reportable {
                                ctx.notify_attr_changed(
                                    self.endpoint_id,
                                    Self::CLUSTER.id,
                                    AttributeId::RemainingTime as _,
                                );
                            }
                        }
                        Err(e) => {
                            error!("OutOfBandMessage::Update failed: set_level failed unexpectedly with set_device == false: {}", e);
                        }
                    }
                })
            }
            OutOfBandMessage::MoveToLevel {
                with_on_off,
                level,
                transition_time,
                options_mask,
                options_override,
            } => {
                if let Err(e) = self.move_to_level(
                    with_on_off,
                    level,
                    transition_time,
                    options_mask,
                    options_override,
                    false,
                ) {
                    error!(
                        "Device initiated MoveToLevel failed: {} | with_on_off: {}, level: {}, transition_time: {:?}, options_mask: {:?}, options_override: {:?}",
                        e, with_on_off, level, transition_time, options_mask, options_override
                    );
                }
            }
            OutOfBandMessage::Move {
                with_on_off,
                move_mode,
                rate,
                options_mask,
                options_override,
            } => {
                if let Err(e) =
                    self.move_command(with_on_off, move_mode, rate, options_mask, options_override)
                {
                    error!(
                        "Device initiated Move failed: {} | with_on_off: {}, move_mode: {:?}, rate: {:?}, options_mask: {:?}, options_override: {:?}",
                        e, with_on_off, move_mode, rate, options_mask, options_override
                    );
                }
            }
            OutOfBandMessage::Step {
                with_on_off,
                step_mode,
                step_size,
                transition_time,
                options_mask,
                options_override,
            } => {
                if let Err(e) = self.step(
                    with_on_off,
                    step_mode,
                    step_size,
                    transition_time,
                    options_mask,
                    options_override,
                ) {
                    error!(
                        "Device initiated Step failed: {} | with_on_off: {}, step_mode: {:?}, step_size: {}, transition_time: {:?}, options_mask: {:?}, options_override: {:?}",
                        e, with_on_off, step_mode, step_size, transition_time, options_mask, options_override
                    );
                }
            }
            OutOfBandMessage::Stop => {
                self.task_signal.signal(Task::Stop);
                if self.with_state(|state| {
                    state.write_remaining_time_quietly(Duration::from_millis(0), false)
                }) {
                    ctx.notify_attr_changed(
                        self.endpoint_id,
                        Self::CLUSTER.id,
                        AttributeId::RemainingTime as _,
                    );
                }
            }
        }
    }
}

impl<H: LevelControlHooks, OH: OnOffHooks> ClusterHandler for LevelControlHandler<'_, H, OH> {
    fn lifecycle(&self, ctx: impl HandlerContext, op: LifecycleOp) -> Result<(), DmError> {
        match op {
            LifecycleOp::Startup => {
                self.load_persisted(ctx.kv())?;
                self.startup();
                ctx.notify_cluster_changed(self.endpoint_id, Self::CLUSTER.id);

                Ok(())
            }
            LifecycleOp::FactoryReset => Ok(self.factory_reset(&ctx)?),
            LifecycleOp::FabricRemoval { .. }
            | LifecycleOp::FailSafeCommit
            | LifecycleOp::FailSafeExpiry => Ok(()),
        }
    }

    const CLUSTER: Cluster<'static> = H::CLUSTER;

    // Runs an async task manager for the cluster handler.
    async fn run(&self, ctx: impl HandlerContext) -> Result<(), RunError> {
        let mut persist = pin!(self
            .persist
            .run(H::PERSIST_DELAY_MS, || self.save(ctx.kv())));

        let mut hooks_fut = pin!(self
            .hooks
            .run(|message| self.handle_out_of_band_message(&ctx, message)));

        loop {
            let mut task = match select3(
                &mut hooks_fut,
                self.task_signal.wait_signalled(),
                &mut persist,
            ).await {
                Either3::First(_) => panic!("LevelControlHooks::run returned; implementers MUST not return. Implementations should loop forever or await core::future::pending::<()>()."),
                Either3::Second(task) => task,
                Either3::Third(_) => unreachable!(),
            };

            loop {
                match select4(
                    &mut hooks_fut,
                    self.task_manager(&ctx, task),
                    self.task_signal.wait_signalled(),
                    &mut persist,
                )
                .await
                {
                    Either4::First(_) => panic!("LevelControlHooks::run returned; implementers MUST not return. Implementations should loop forever or await core::future::pending::<()>()."),
                    Either4::Second(_) => break,
                    Either4::Third(new_task) => task = new_task,
                    Either4::Fourth(_) => unreachable!(),
                };
            }
        }
    }

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn current_level(&self, _ctx: impl ReadContext) -> Result<Nullable<u8>, DmError> {
        match self.current_level() {
            Some(level) => Ok(Nullable::some(level)),
            None => Ok(Nullable::none()),
        }
    }

    fn on_level(&self, _ctx: impl ReadContext) -> Result<Nullable<u8>, DmError> {
        Ok(self.with_state(|state| state.on_level.clone()))
    }

    fn set_on_level(&self, ctx: impl WriteContext, value: Nullable<u8>) -> Result<(), DmError> {
        if let Some(level) = value.clone().into_option() {
            if level > H::MAX_LEVEL || level < H::MIN_LEVEL {
                return Err(ImStatusErrorCode::ConstraintError.into());
            }
        }

        self.write_persisted(ctx, |persisted| persisted.on_level = value)
    }

    fn options(&self, _ctx: impl ReadContext) -> Result<OptionsBitmap, DmError> {
        Ok(self.with_state(|state| state.options))
    }

    fn set_options(&self, ctx: impl WriteContext, value: OptionsBitmap) -> Result<(), DmError> {
        self.write_persisted(ctx, |persisted| persisted.options = value)
    }

    fn remaining_time(&self, _ctx: impl ReadContext) -> Result<u16, DmError> {
        Ok(self.with_state(|state| state.remaining_time))
    }

    fn max_level(&self, _ctx: impl ReadContext) -> Result<u8, DmError> {
        Ok(H::MAX_LEVEL)
    }

    fn min_level(&self, _ctx: impl ReadContext) -> Result<u8, DmError> {
        Ok(H::MIN_LEVEL)
    }

    fn on_off_transition_time(&self, _ctx: impl ReadContext) -> Result<u16, DmError> {
        Ok(self.with_state(|state| state.on_off_transition_time))
    }

    fn set_on_off_transition_time(
        &self,
        ctx: impl WriteContext,
        value: u16,
    ) -> Result<(), DmError> {
        self.write_persisted(ctx, |persisted| persisted.on_off_transition_time = value)
    }

    fn on_transition_time(&self, _ctx: impl ReadContext) -> Result<Nullable<u16>, DmError> {
        Ok(self.with_state(|state| state.on_transition_time.clone()))
    }

    fn set_on_transition_time(
        &self,
        ctx: impl WriteContext,
        value: Nullable<u16>,
    ) -> Result<(), DmError> {
        self.write_persisted(ctx, |persisted| persisted.on_transition_time = value)
    }

    fn off_transition_time(&self, _ctx: impl ReadContext) -> Result<Nullable<u16>, DmError> {
        Ok(self.with_state(|state| state.off_transition_time.clone()))
    }

    fn set_off_transition_time(
        &self,
        ctx: impl WriteContext,
        value: Nullable<u16>,
    ) -> Result<(), DmError> {
        self.write_persisted(ctx, |persisted| persisted.off_transition_time = value)
    }

    fn default_move_rate(&self, _ctx: impl ReadContext) -> Result<Nullable<u8>, DmError> {
        Ok(self.with_state(|state| state.default_move_rate.clone()))
    }

    fn set_default_move_rate(
        &self,
        ctx: impl WriteContext,
        value: Nullable<u8>,
    ) -> Result<(), DmError> {
        // The spec is not explicit about what should be done if this happens.
        // For now we error out if DefaultMoveRate is equal to 0 as this is invalid
        // until spec defines a behaviour.
        if Some(0) == value.clone().into_option() {
            return Err(ImStatusErrorCode::Failure.into());
        }

        self.write_persisted(ctx, |persisted| persisted.default_move_rate = value)
    }

    fn start_up_current_level(&self, _ctx: impl ReadContext) -> Result<Nullable<u8>, DmError> {
        Ok(self.with_state(|state| state.start_up_current_level.clone()))
    }

    fn set_start_up_current_level(
        &self,
        ctx: impl WriteContext,
        value: Nullable<u8>,
    ) -> Result<(), DmError> {
        // According to the current spec, this attribute does not have any constraints at this stage.
        // However, it's usage is bounded by min/max hence it makes sense to restrict the settable values to this range.
        if let Some(level) = value.clone().into_option() {
            if level > H::MAX_LEVEL || level < H::MIN_LEVEL {
                return Err(ImStatusErrorCode::ConstraintError.into());
            }
        }

        self.write_persisted(ctx, |persisted| persisted.start_up_current_level = value)
    }

    fn handle_move_to_level(
        &self,
        _ctx: impl InvokeContext,
        request: MoveToLevelRequest<'_>,
    ) -> Result<(), DmError> {
        let level = request.level()?;
        let transition_time = {
            let v = request.transition_time()?;
            v.into_option()
        };
        let options_mask = request.options_mask()?;
        let options_override = request.options_override()?;
        self.move_to_level(
            false,
            level,
            transition_time,
            options_mask,
            options_override,
            false,
        )
    }

    fn handle_move(
        &self,
        _ctx: impl InvokeContext,
        request: MoveRequest<'_>,
    ) -> Result<(), DmError> {
        self.move_command(
            false,
            request.move_mode()?,
            request.rate()?.into_option(),
            request.options_mask()?,
            request.options_override()?,
        )
    }

    fn handle_step(
        &self,
        _ctx: impl InvokeContext,
        request: StepRequest<'_>,
    ) -> Result<(), DmError> {
        let step_mode = request.step_mode()?;
        let step_size = request.step_size()?;
        let transition_time = {
            let v = request.transition_time()?;
            v.into_option()
        };
        let options_mask = request.options_mask()?;
        let options_override = request.options_override()?;
        self.step(
            false,
            step_mode,
            step_size,
            transition_time,
            options_mask,
            options_override,
        )
    }

    fn handle_stop(
        &self,
        ctx: impl InvokeContext,
        request: StopRequest<'_>,
    ) -> Result<(), DmError> {
        let options_mask = request.options_mask()?;
        let options_override = request.options_override()?;
        self.stop(&ctx, false, options_mask, options_override)
    }

    fn handle_move_to_level_with_on_off(
        &self,
        _ctx: impl InvokeContext,
        request: MoveToLevelWithOnOffRequest<'_>,
    ) -> Result<(), DmError> {
        let level = request.level()?;
        let transition_time = {
            let v = request.transition_time()?;
            v.into_option()
        };
        let options_mask = request.options_mask()?;
        let options_override = request.options_override()?;
        self.move_to_level(
            true,
            level,
            transition_time,
            options_mask,
            options_override,
            false,
        )
    }

    fn handle_move_with_on_off(
        &self,
        _ctx: impl InvokeContext,
        request: MoveWithOnOffRequest<'_>,
    ) -> Result<(), DmError> {
        self.move_command(
            true,
            request.move_mode()?,
            request.rate()?.into_option(),
            request.options_mask()?,
            request.options_override()?,
        )
    }

    fn handle_step_with_on_off(
        &self,
        _ctx: impl InvokeContext,
        request: StepWithOnOffRequest<'_>,
    ) -> Result<(), DmError> {
        let step_mode = request.step_mode()?;
        let step_size = request.step_size()?;
        let transition_time = {
            let v = request.transition_time()?;
            v.into_option()
        };
        let options_mask = request.options_mask()?;
        let options_override = request.options_override()?;
        self.step(
            true,
            step_mode,
            step_size,
            transition_time,
            options_mask,
            options_override,
        )
    }

    fn handle_stop_with_on_off(
        &self,
        ctx: impl InvokeContext,
        request: StopWithOnOffRequest<'_>,
    ) -> Result<(), DmError> {
        let options_mask = request.options_mask()?;
        let options_override = request.options_override()?;
        self.stop(&ctx, true, options_mask, options_override)
    }

    fn handle_move_to_closest_frequency(
        &self,
        _ctx: impl InvokeContext,
        _request: MoveToClosestFrequencyRequest<'_>,
    ) -> Result<(), DmError> {
        Err(ImStatusErrorCode::InvalidCommand.into())
    }
}

pub trait LevelControlHooks: MaybeSendSync {
    const MIN_LEVEL: u8;
    const MAX_LEVEL: u8;
    const FASTEST_RATE: u8;
    const CLUSTER: Cluster<'static>;

    // Initial values of the attributes the handler persists itself, under the
    // KV key it is constructed with. `None` stands for null.

    /// The initial value of the `OnLevel` attribute.
    const ON_LEVEL: Option<u8> = None;
    /// The initial value of the `Options` attribute.
    const OPTIONS: OptionsBitmap = OptionsBitmap::empty();
    /// The initial value of the `OnOffTransitionTime` attribute.
    const ON_OFF_TRANSITION_TIME: u16 = 0;
    /// The initial value of the `OnTransitionTime` attribute.
    const ON_TRANSITION_TIME: Option<u16> = None;
    /// The initial value of the `OffTransitionTime` attribute.
    const OFF_TRANSITION_TIME: Option<u16> = None;
    /// The initial value of the `DefaultMoveRate` attribute.
    const DEFAULT_MOVE_RATE: Option<u8> = None;
    /// The initial value of the `StartUpCurrentLevel` attribute.
    const START_UP_CURRENT_LEVEL: Option<u8> = None;
    /// The initial value of the `CurrentLevel` attribute, used until the
    /// handler has persisted one.
    const CURRENT_LEVEL: Option<u8> = None;

    /// How long `CurrentLevel` has to stay unchanged before the handler
    /// persists it, in milliseconds. Transitions keep changing it, so they
    /// are persisted once, when they end; this delay also bounds the flash
    /// writes caused by a burst of commands, at the cost of losing the last
    /// change on a power loss within this window.
    const PERSIST_DELAY_MS: u32 = 3000;

    /// Implements the business logic for setting the level of the device.
    /// Returns the level the device was set to.
    /// If this method returns Err, the `LevelControlHandler` will represent this as an error with `ImStatusCode` of `Failure`.
    ///
    /// The handler owns and persists the `CurrentLevel` attribute; this is the only
    /// responsibility of this method. On startup, it is called with the restored level.
    #[allow(clippy::result_unit_err)]
    fn set_device_level(&self, level: u8) -> Result<Option<u8>, ()>;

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
        pending::<()>()
    }
}

impl<T> LevelControlHooks for &T
where
    T: LevelControlHooks,
{
    const MIN_LEVEL: u8 = T::MIN_LEVEL;
    const MAX_LEVEL: u8 = T::MAX_LEVEL;
    const FASTEST_RATE: u8 = T::FASTEST_RATE;
    const CLUSTER: Cluster<'static> = T::CLUSTER;
    const ON_LEVEL: Option<u8> = T::ON_LEVEL;
    const OPTIONS: OptionsBitmap = T::OPTIONS;
    const ON_OFF_TRANSITION_TIME: u16 = T::ON_OFF_TRANSITION_TIME;
    const ON_TRANSITION_TIME: Option<u16> = T::ON_TRANSITION_TIME;
    const OFF_TRANSITION_TIME: Option<u16> = T::OFF_TRANSITION_TIME;
    const DEFAULT_MOVE_RATE: Option<u8> = T::DEFAULT_MOVE_RATE;
    const START_UP_CURRENT_LEVEL: Option<u8> = T::START_UP_CURRENT_LEVEL;
    const CURRENT_LEVEL: Option<u8> = T::CURRENT_LEVEL;
    const PERSIST_DELAY_MS: u32 = T::PERSIST_DELAY_MS;

    fn set_device_level(&self, level: u8) -> Result<Option<u8>, ()> {
        (*self).set_device_level(level)
    }

    fn run<F: Fn(OutOfBandMessage) + MaybeSend>(&self, notify: F) -> impl Future<Output = ()> {
        (*self).run(notify)
    }
}

/// This is a phantom type for when the LevelControl cluster is not coupled with an OnOff cluster.
/// This type should only be used for annotations and not for actual OnOff functionality.
/// All methods will panic.
pub struct NoOnOff;

impl OnOffHooks for NoOnOff {
    const CLUSTER: Cluster<'static> = ON_OFF_FULL_CLUSTER;

    fn set_on_off(&self, _on: bool) {
        panic!("NoOnOff: set_on_off called unexpectedly - this phantom type should not be used for OnOff functionality")
    }

    async fn handle_off_with_effect(&self, _effect: super::on_off::EffectVariantEnum) {
        panic!("NoOnOff: handle_off_with_effect called unexpectedly - this phantom type should not be used for OnOff functionality")
    }
}

/// Scenes Management integration for the LevelControl cluster. The
/// only scenable attribute is `CurrentLevel`; apply routes through
/// `MoveToLevel` with the scene's transition time.
impl<H, OH> SceneClusterHandler for LevelControlHandler<'_, H, OH>
where
    H: LevelControlHooks,
    OH: OnOffHooks,
{
    const CLUSTER_ID: ClusterId = FULL_CLUSTER.id;

    fn endpoint_id(&self) -> EndptId {
        self.endpoint_id
    }

    fn is_scenable_attribute(attribute_id: AttrId) -> bool {
        attribute_id == AttributeId::CurrentLevel as AttrId
    }

    fn capture<P: TLVBuilderParent>(
        &self,
        avp_array: AttributeValuePairStructArrayBuilder<P>,
    ) -> Result<AttributeValuePairStructArrayBuilder<P>, DmError> {
        // `CurrentLevel` is nullable; null → skip the AVP entry.
        if let Some(level) = self.current_level() {
            avp_array.push_u8(AttributeId::CurrentLevel as AttrId, level)
        } else {
            Ok(avp_array)
        }
    }

    async fn apply<C: HandlerContext>(
        &self,
        _ctx: &C,
        avp_list: &TLVArray<'_, AttributeValuePairStruct<'_>>,
        transition_time_ms: u32,
    ) -> Result<(), DmError> {
        for avp in avp_list.iter() {
            let avp = avp?;
            if avp.attribute_id()? != AttributeId::CurrentLevel as AttrId {
                continue;
            }
            let Some(level) = avp.value_unsigned_8()? else {
                continue;
            };
            // Reuse the command-driven `MoveToLevel` pipeline with
            // `scene_apply=true` (suppresses `SceneValid` drift on
            // every step) and `with_on_off=false` (OnOff lands its own
            // AVP via `OnOffHandler::apply`). RecallScene transition
            // time is ms; MoveToLevel is deciseconds — convert with
            // saturation.
            let transition_ds = (transition_time_ms / 100).min(u16::MAX as u32) as u16;
            return self.move_to_level(
                false,
                level,
                Some(transition_ds),
                OptionsBitmap::empty(),
                OptionsBitmap::empty(),
                true,
            );
        }
        Ok(())
    }
}

pub mod test {
    use crate::dm::clusters::app::level_control::{
        AttributeId, CommandId, Feature, LevelControlHooks, FULL_CLUSTER,
    };
    use crate::dm::Cluster;
    use crate::with;

    pub struct TestLevelControlDeviceLogic;

    impl TestLevelControlDeviceLogic {
        pub const fn new() -> Self {
            Self
        }
    }

    impl Default for TestLevelControlDeviceLogic {
        fn default() -> Self {
            Self::new()
        }
    }

    impl LevelControlHooks for TestLevelControlDeviceLogic {
        const MIN_LEVEL: u8 = 1;
        const MAX_LEVEL: u8 = 254;
        const FASTEST_RATE: u8 = 50;
        const CLUSTER: Cluster<'static> = FULL_CLUSTER
            .with_revision(6)
            .with_features(Feature::ON_OFF.bits())
            .with_attrs(with!(
                required;
                AttributeId::CurrentLevel
                | AttributeId::MinLevel
                | AttributeId::MaxLevel
                | AttributeId::OnLevel
                | AttributeId::Options
            ))
            .with_cmds(with!(
                CommandId::MoveToLevel
                    | CommandId::Move
                    | CommandId::Step
                    | CommandId::Stop
                    | CommandId::MoveToLevelWithOnOff
                    | CommandId::MoveWithOnOff
                    | CommandId::StepWithOnOff
                    | CommandId::StopWithOnOff
            ));

        const CURRENT_LEVEL: Option<u8> = Some(1);

        // Tests restart the device right after a change, so persist at once.
        const PERSIST_DELAY_MS: u32 = 0;

        fn set_device_level(&self, level: u8) -> Result<Option<u8>, ()> {
            // This is where business logic is implemented to physically change the level of the device.
            info!("TestLevelControlDeviceLogic: setting level to {}", level);
            Ok(Some(level))
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::test::TestLevelControlDeviceLogic;
    use super::{LevelControlHandler, MoveModeEnum, NoOnOff, OptionsBitmap, PersistedAttrs};
    use crate::dm::clusters::app::on_off::test::TestOnOffDeviceLogic;
    use crate::dm::clusters::app::on_off::OnOffHandler;
    use crate::dm::Dataver;
    use crate::persist::MemKvBlobStore;
    use crate::persist::{Persist, SharedKvBlobStore};
    use crate::tlv::Nullable;
    use crate::utils::sync::blocking::Mutex;

    const KV_KEY: u16 = crate::persist::VENDOR_KEYS_START;

    /// Catches drift between `TestLevelControlDeviceLogic::CLUSTER` and
    /// `LevelControlHandler::validate()`.
    #[test]
    fn test_logic_passes_handler_validate() {
        let level_logic = TestLevelControlDeviceLogic::new();
        let on_off_logic = TestOnOffDeviceLogic::new(false);
        let level = LevelControlHandler::new(Dataver::new(1), 1, KV_KEY, &level_logic);
        let on_off = OnOffHandler::new(Dataver::new(2), 1, KV_KEY + 1, &on_off_logic);
        on_off.init(Some(&level));
        level.init(Some(&on_off));
    }

    /// A Move while the light is off, without `EXECUTE_IF_OFF` in the mask, reads the
    /// Options attribute, and must not lock the state twice to do it.
    #[test]
    fn move_while_off() {
        let level_logic = TestLevelControlDeviceLogic::new();
        let on_off_logic = TestOnOffDeviceLogic::new(false);
        let level = LevelControlHandler::new(Dataver::new(1), 1, KV_KEY, &level_logic);
        let on_off = OnOffHandler::new(Dataver::new(2), 1, KV_KEY + 1, &on_off_logic);
        on_off.init(Some(&level));
        level.init(Some(&on_off));

        assert!(!on_off.on_off());
        level
            .move_command(
                false,
                MoveModeEnum::Up,
                Some(10),
                OptionsBitmap::empty(),
                OptionsBitmap::empty(),
            )
            .unwrap();
    }

    #[test]
    fn startup_restores_persisted_attributes() {
        let buf = Mutex::new([0u8; 256]);
        let kv = SharedKvBlobStore::new(MemKvBlobStore::default(), &buf);

        let level_logic = TestLevelControlDeviceLogic::new();
        let level =
            LevelControlHandler::<_, NoOnOff>::new(Dataver::new(1), 1, KV_KEY, &level_logic);

        // What a previous run of the handler would have saved.
        let saved = PersistedAttrs {
            current_level: Nullable::some(77),
            on_level: Nullable::some(42),
            on_off_transition_time: 7,
            start_up_current_level: Nullable::some(100),
            ..level.with_state(|state| state.persisted(None))
        };
        Persist::new(&kv).store_tlv(KV_KEY, &saved).unwrap();

        level.load_persisted(&kv).unwrap();

        assert_eq!(level.current_level(), Some(77));
        assert_eq!(
            level.with_state(|state| state.persisted(level.current_level())),
            saved
        );
    }
}
