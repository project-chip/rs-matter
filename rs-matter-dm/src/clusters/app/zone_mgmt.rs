/*
 *
 *    Copyright (c) 2026 Project CHIP Authors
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

//! Implementation of the Matter Zone Management cluster (0x0550).
//!
//! Manages 2-D Cartesian detection regions ("zones") on a camera and
//! the duration triggers that turn those zones into `ZoneTriggered` /
//! `ZoneStopped` events. Zones are referenced by ID from
//! `ZoneTriggered` / `ZoneStopped` events and from the
//! `PushAvStreamTransport` cluster, so once a zone is created its ID
//! must remain stable until explicitly removed.
//!
//! # Architecture (Pattern B1 — "Hooks")
//!
//! [`ZoneMgmtHandler`] owns all spec-defined state (zone table, trigger
//! table, global sensitivity) and performs all spec validation. The
//! application provides a [`ZoneMgmtHooks`] implementation that hears
//! about lifecycle changes and feeds them into the camera's actual
//! motion-detection pipeline, which reports what it detects with
//! [`ZoneMgmtHandler::zone_activity`]. The handler turns those reports into
//! `ZoneTriggered` / `ZoneStopped` events, as the zone's trigger says.
//!
//! # Const generics
//!
//! * `NZ` — maximum number of zones (manufacturer + user-defined).
//! * `NV` — maximum number of vertices per zone polygon.
//! * `NT` — maximum number of triggers (typically equals `NZ`).
//!
//! # Feature support in this revision
//!
//! * `TWO_DIMENSIONAL_CARTESIAN_ZONE` — fully supported.
//! * `USER_DEFINED` — fully supported (Create / Update / Remove).
//! * `PER_ZONE_SENSITIVITY` — not yet (per-zone `sensitivity` field on
//!   triggers is accepted but not enforced).
//! * `FOCUS_ZONES` — not yet.

use core::cell::{Cell, RefCell};
use core::future::Future;

use crate::dm::{
    ArrayAttributeRead, Cluster, Dataver, EndptId, HandlerContext, InvokeContext, ReadContext,
    WriteContext,
};
use crate::error::{Error, ErrorCode};
use crate::tlv::{TLVBuilderParent, Utf8Str};
use crate::utils::futures::select;
use crate::utils::storage::{String as HString, Vec};
use crate::utils::sync::blocking::Mutex;
use crate::utils::sync::{MaybeSend, MaybeSendSync, Notification};
use crate::utils::timers::{Duration, Instant, Timer};
use crate::with;

#[allow(unused_imports)]
pub use crate::dm::clusters::decl::zone_management::*;

use super::super::decl::zone_management as decl;

/// Maximum length, in bytes, of a zone `name` string.
pub const MAX_ZONE_NAME_LEN: usize = 32;

/// Maximum length, in bytes, of a zone `color` string (`#RRGGBB` or `#RRGGBBAA`).
pub const MAX_ZONE_COLOR_LEN: usize = 9;

/// Maximum number of vertices of a zone.
pub const MAX_ZONE_VERTICES: usize = 12;

/// Errors a [`ZoneMgmtHooks`] implementation can surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ZoneError {
    ResourceExhausted,
    DynamicConstraint,
    NotFound,
    Failure,
}

impl From<ZoneError> for Error {
    fn from(e: ZoneError) -> Self {
        match e {
            ZoneError::ResourceExhausted => ErrorCode::ResourceExhausted.into(),
            ZoneError::DynamicConstraint => ErrorCode::DynamicConstraintError.into(),
            ZoneError::NotFound => ErrorCode::NotFound.into(),
            ZoneError::Failure => ErrorCode::Failure.into(),
        }
    }
}

/// One row in the `Zones` attribute. Vertices are stored inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone<const NV: usize> {
    pub zone_id: u16,
    pub zone_type: ZoneTypeEnum,
    pub zone_source: ZoneSourceEnum,
    pub name: HString<MAX_ZONE_NAME_LEN>,
    pub zone_use: ZoneUseEnum,
    pub vertices: Vec<(u16, u16), NV>,
    pub color: Option<HString<MAX_ZONE_COLOR_LEN>>,
}

/// One row in the `Triggers` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Trigger {
    pub zone_id: u16,
    pub initial_duration: u32,
    pub augmentation_duration: u32,
    pub max_duration: u32,
    pub blind_duration: u32,
    pub sensitivity: Option<u8>,
}

/// Application hooks for the side-effecting pieces of zone-management
/// lifecycle. Each method has a no-op default body — implementors only
/// need to override the events they actually care about.
#[allow(unused_variables)]
pub trait ZoneMgmtHooks<const NV: usize>: MaybeSendSync {
    fn zone_created(
        &self,
        zone: &Zone<NV>,
    ) -> impl Future<Output = Result<(), ZoneError>> + MaybeSend {
        async { Ok(()) }
    }

    fn zone_updated(
        &self,
        zone: &Zone<NV>,
    ) -> impl Future<Output = Result<(), ZoneError>> + MaybeSend {
        async { Ok(()) }
    }

    fn zone_removed(
        &self,
        zone_id: u16,
    ) -> impl Future<Output = Result<(), ZoneError>> + MaybeSend {
        async { Ok(()) }
    }

    fn trigger_set(
        &self,
        trigger: &Trigger,
    ) -> impl Future<Output = Result<(), ZoneError>> + MaybeSend {
        async { Ok(()) }
    }

    fn trigger_removed(
        &self,
        zone_id: u16,
    ) -> impl Future<Output = Result<(), ZoneError>> + MaybeSend {
        async { Ok(()) }
    }

    fn set_sensitivity(
        &self,
        value: u8,
    ) -> impl Future<Output = Result<(), ZoneError>> + MaybeSend {
        async { Ok(()) }
    }
}

impl<const NV: usize, T> ZoneMgmtHooks<NV> for &T
where
    T: ZoneMgmtHooks<NV>,
{
    fn zone_created(&self, zone: &Zone<NV>) -> impl Future<Output = Result<(), ZoneError>> {
        (*self).zone_created(zone)
    }

    fn zone_updated(&self, zone: &Zone<NV>) -> impl Future<Output = Result<(), ZoneError>> {
        (*self).zone_updated(zone)
    }

    fn zone_removed(&self, zone_id: u16) -> impl Future<Output = Result<(), ZoneError>> {
        (*self).zone_removed(zone_id)
    }

    fn trigger_set(&self, trigger: &Trigger) -> impl Future<Output = Result<(), ZoneError>> {
        (*self).trigger_set(trigger)
    }

    fn trigger_removed(&self, zone_id: u16) -> impl Future<Output = Result<(), ZoneError>> {
        (*self).trigger_removed(zone_id)
    }

    fn set_sensitivity(&self, value: u8) -> impl Future<Output = Result<(), ZoneError>> {
        (*self).set_sensitivity(value)
    }
}

/// Static configuration for a [`ZoneMgmtHandler`].
#[derive(Debug, Clone, Copy)]
pub struct ZoneMgmtConfig {
    pub max_zones: u8,
    pub max_user_defined_zones: u8,
    /// 0 disables the global `Sensitivity` attribute.
    pub sensitivity_max: u8,
    pub default_sensitivity: u8,
    /// Maximum vertex coordinates accepted by `CreateTwoDCartesianZone`
    /// / `UpdateTwoDCartesianZone` (advertised via `TwoDCartesianMax`).
    pub two_d_cartesian_max: (u16, u16),
}

/// Where a zone with a trigger is in its triggering.
#[derive(Debug, Clone, Copy)]
enum Activity {
    /// Triggered at `since`, until `detected` seconds later at most - or its
    /// trigger's `MaxDuration` - extended from `prev` last; `count` detections.
    Triggered {
        since: Instant,
        detected: u32,
        prev: u32,
        count: u32,
    },
    /// Stopped; it ignores what is detected until `until`.
    Blind { until: Instant },
}

/// The zones that stopped and triggered as time went by, in that order.
struct Changes<const NT: usize> {
    stopped: Vec<(u16, ZoneEventStoppedReasonEnum), NT>,
    triggered: Vec<(u16, ZoneEventTriggeredReasonEnum), NT>,
    /// When the next zone may stop, or end its blind period.
    next: Option<Instant>,
}

struct State<const NZ: usize, const NV: usize, const NT: usize> {
    zones: Vec<Zone<NV>, NZ>,
    triggers: Vec<Trigger, NT>,
    sensitivity: u8,
    seeded: bool,
    /// The triggering of the zones being triggered, or blind.
    activity: Vec<(u16, Activity), NT>,
    /// The zones with activity detected, not yet taken in.
    detected: Vec<(u16, ZoneEventTriggeredReasonEnum), NT>,
}

impl<const NZ: usize, const NV: usize, const NT: usize> State<NZ, NV, NT> {
    const fn new() -> Self {
        Self {
            zones: Vec::new(),
            triggers: Vec::new(),
            sensitivity: 0,
            seeded: false,
            activity: Vec::new(),
            detected: Vec::new(),
        }
    }

    /// Move the zones' triggering on to `now`: stop those whose time is up,
    /// end blind periods, and take in what was detected - triggering a zone,
    /// or extending its triggering as its trigger says.
    fn advance(&mut self, now: Instant) -> Changes<NT> {
        let Self {
            triggers,
            activity,
            detected,
            ..
        } = self;
        let trigger = |zone: u16| triggers.iter().find(|t| t.zone_id == zone).copied();
        let mut changes = Changes {
            stopped: Vec::new(),
            triggered: Vec::new(),
            next: None,
        };

        activity.retain_mut(|(zone, state)| match *state {
            Activity::Blind { until } => until > now,
            Activity::Triggered {
                since, detected, ..
            } => {
                let Some(trigger) = trigger(*zone) else {
                    return false;
                };
                let stop_at = since + secs(detected.min(trigger.max_duration));
                if now < stop_at {
                    return true;
                }

                // Detected for its whole duration first, else timed out.
                let reason = if detected <= trigger.max_duration {
                    ZoneEventStoppedReasonEnum::ActionStopped
                } else {
                    ZoneEventStoppedReasonEnum::Timeout
                };
                let _ = changes.stopped.push((*zone, reason));

                let until = stop_at + secs(trigger.blind_duration);
                *state = Activity::Blind { until };
                until > now
            }
        });

        for (zone, reason) in detected.iter().copied() {
            let Some(trigger) = trigger(zone) else {
                continue;
            };

            match activity.iter_mut().find(|(z, _)| *z == zone) {
                None => {
                    let triggered = Activity::Triggered {
                        since: now,
                        detected: trigger.initial_duration,
                        prev: trigger.initial_duration,
                        count: 1,
                    };
                    if activity.push((zone, triggered)).is_ok() {
                        let _ = changes.triggered.push((zone, reason));
                    }
                }
                Some((_, Activity::Blind { .. })) => (),
                Some((
                    _,
                    Activity::Triggered {
                        since,
                        detected,
                        prev,
                        count,
                    },
                )) => {
                    // Extended on the first detection after the one that
                    // triggered it, then only once it ran past the duration
                    // it had before the last extension.
                    *count += 1;
                    let elapsed = now.duration_since(*since).as_secs();
                    if *count <= 2 || elapsed > u64::from(*prev) {
                        *prev = *detected;
                        *detected = detected.saturating_add(trigger.augmentation_duration);
                    }
                }
            }
        }
        detected.clear();

        changes.next = activity
            .iter()
            .filter_map(|(zone, state)| match *state {
                Activity::Blind { until } => Some(until),
                Activity::Triggered {
                    since, detected, ..
                } => trigger(*zone).map(|t| since + secs(detected.min(t.max_duration))),
            })
            .min();

        changes
    }
}

/// Handler for the Zone Management cluster (0x0550).
pub struct ZoneMgmtHandler<H, const NZ: usize, const NV: usize, const NT: usize>
where
    H: ZoneMgmtHooks<NV>,
{
    dataver: Dataver,
    endpoint_id: EndptId,
    config: ZoneMgmtConfig,
    features: u32,
    hooks: H,
    state: Mutex<RefCell<State<NZ, NV, NT>>>,
    next_id: Mutex<Cell<u16>>,
    /// Fires when activity is detected, or triggers change.
    activity_changed: Notification,
}

impl<H, const NZ: usize, const NV: usize, const NT: usize> ZoneMgmtHandler<H, NZ, NV, NT>
where
    H: ZoneMgmtHooks<NV>,
{
    /// Cluster metadata advertising `TWO_DIMENSIONAL_CARTESIAN_ZONE` +
    /// `USER_DEFINED`.
    pub const CLUSTER: Cluster<'static> = decl::FULL_CLUSTER
        .with_revision(1)
        .with_features(
            decl::Feature::TWO_DIMENSIONAL_CARTESIAN_ZONE.bits()
                | decl::Feature::USER_DEFINED.bits(),
        )
        .with_attrs(with!(
            required;
            AttributeId::MaxUserDefinedZones
                | AttributeId::MaxZones
                | AttributeId::Zones
                | AttributeId::Triggers
                | AttributeId::SensitivityMax
                | AttributeId::Sensitivity
                | AttributeId::TwoDCartesianMax
        ))
        .with_cmds(with!(
            decl::CommandId::CreateTwoDCartesianZone
                | decl::CommandId::UpdateTwoDCartesianZone
                | decl::CommandId::RemoveZone
                | decl::CommandId::CreateOrUpdateTrigger
                | decl::CommandId::RemoveTrigger
        ));

    pub const fn new(
        dataver: Dataver,
        endpoint_id: EndptId,
        config: ZoneMgmtConfig,
        features: u32,
        hooks: H,
    ) -> Self {
        Self {
            dataver,
            endpoint_id,
            config,
            features,
            hooks,
            state: Mutex::new(RefCell::new(State::new())),
            next_id: Mutex::new(Cell::new(1)),
            activity_changed: Notification::new(),
        }
    }

    pub const fn adapt(self) -> decl::HandlerAsyncAdaptor<Self> {
        decl::HandlerAsyncAdaptor(self)
    }

    pub const fn endpoint_id(&self) -> EndptId {
        self.endpoint_id
    }

    /// Report triggering activity detected in zone `zone_id`, e.g. by the
    /// camera's motion detection. The first detection triggers the zone
    /// (the `ZoneTriggered` event); later ones extend its triggering as its
    /// trigger says, until it stops (`ZoneStopped`) and stays blind for a
    /// while. A zone without a trigger ignores it.
    pub fn zone_activity(&self, zone_id: u16, reason: ZoneEventTriggeredReasonEnum) {
        self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            if !s.detected.iter().any(|(zone, _)| *zone == zone_id) {
                let _ = s.detected.push((zone_id, reason));
            }
        });

        self.activity_changed.notify();
    }

    /// Forget how zone `zone_id` triggers, as its trigger is gone.
    fn forget_activity(&self, zone_id: u16) {
        self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            s.activity.retain(|(zone, _)| *zone != zone_id);
            s.detected.retain(|(zone, _)| *zone != zone_id);
        });

        self.activity_changed.notify();
    }

    /// Pre-seed a manufacturer zone at boot. The supplied zone gets a
    /// fresh ID and `zone_source` is forced to `Mfg`. Such zones cannot
    /// be removed via `RemoveZone`. Returns the assigned ID.
    pub fn add_mfg_zone(&self, mut zone: Zone<NV>) -> Result<u16, Error> {
        zone.zone_source = ZoneSourceEnum::Mfg;
        zone.zone_id = self.alloc_zone_id();
        let id = zone.zone_id;
        let pushed = self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            s.zones.push(zone).is_ok()
        });
        if !pushed {
            return Err(ErrorCode::ResourceExhausted.into());
        }
        self.dataver.changed();
        Ok(id)
    }

    fn alloc_zone_id(&self) -> u16 {
        self.next_id.lock(|cell| {
            let mut id = cell.get();
            if id == 0 {
                id = 1;
            }
            cell.set(id.wrapping_add(1).max(1));
            id
        })
    }

    fn ensure_seeded(&self) {
        self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            if !s.seeded {
                s.sensitivity = self.config.default_sensitivity;
                s.seeded = true;
            }
        });
    }

    fn has_feature(&self, bit: u32) -> bool {
        self.features & bit != 0
    }

    fn user_defined_zone_count(&self) -> usize {
        self.state.lock(|cell| {
            cell.borrow()
                .zones
                .iter()
                .filter(|z| z.zone_source == ZoneSourceEnum::User)
                .count()
        })
    }

    /// Validate-and-extract a `TwoDCartesianZoneStruct` payload.
    #[allow(clippy::type_complexity)]
    fn parse_zone_payload(
        &self,
        s: &TwoDCartesianZoneStruct<'_>,
    ) -> Result<
        (
            HString<MAX_ZONE_NAME_LEN>,
            ZoneUseEnum,
            Vec<(u16, u16), NV>,
            Option<HString<MAX_ZONE_COLOR_LEN>>,
        ),
        Error,
    > {
        let name_str: Utf8Str<'_> = s.name()?;
        let mut name: HString<MAX_ZONE_NAME_LEN> = HString::new();
        if name_str.len() > MAX_ZONE_NAME_LEN || name.push_str(name_str).is_err() {
            return Err(ErrorCode::ConstraintError.into());
        }

        let zone_use = s.r#use()?;
        if zone_use == ZoneUseEnum::Focus && !self.has_feature(decl::Feature::FOCUS_ZONES.bits()) {
            return Err(ErrorCode::ConstraintError.into());
        }

        let mut vertices: Vec<(u16, u16), NV> = Vec::new();
        for (index, v) in s.vertices()?.iter().enumerate() {
            if index == MAX_ZONE_VERTICES {
                return Err(ErrorCode::ConstraintError.into());
            }
            let v = v?;
            vertices
                .push((v.x()?, v.y()?))
                .map_err(|_| Error::from(ErrorCode::ResourceExhausted))?;
        }
        if vertices.len() < 3 {
            return Err(ErrorCode::ConstraintError.into());
        }

        let color = match s.color()? {
            Some(c) => {
                let mut h: HString<MAX_ZONE_COLOR_LEN> = HString::new();
                if !matches!(c.len(), 7 | 9) || h.push_str(c).is_err() {
                    return Err(ErrorCode::ConstraintError.into());
                }
                Some(h)
            }
            None => None,
        };

        Ok((name, zone_use, vertices, color))
    }

    /// Check the vertices of a zone being created, or of zone `zone_id` being updated,
    /// against `TwoDCartesianMax` and the other zones.
    fn check_vertices(
        &self,
        zone_use: ZoneUseEnum,
        vertices: &[(u16, u16)],
        zone_id: Option<u16>,
    ) -> Result<(), Error> {
        let (max_x, max_y) = self.config.two_d_cartesian_max;
        if vertices.iter().any(|&(x, y)| x > max_x || y > max_y) {
            return Err(ErrorCode::DynamicConstraintError.into());
        }

        let exists = self.state.lock(|cell| {
            cell.borrow().zones.iter().any(|z| {
                Some(z.zone_id) != zone_id && z.zone_use == zone_use && z.vertices == vertices
            })
        });
        if exists {
            return Err(ErrorCode::AlreadyExists.into());
        }

        if self_intersecting(vertices) {
            return Err(ErrorCode::DynamicConstraintError.into());
        }

        Ok(())
    }
}

impl<H, const NZ: usize, const NV: usize, const NT: usize> ClusterAsyncHandler
    for ZoneMgmtHandler<H, NZ, NV, NT>
where
    H: ZoneMgmtHooks<NV>,
{
    const CLUSTER: Cluster<'static> = Self::CLUSTER;

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    async fn run(&self, ctx: impl HandlerContext) -> Result<(), Error> {
        loop {
            let changes = self
                .state
                .lock(|cell| cell.borrow_mut().advance(Instant::now()));

            for (zone, reason) in changes.stopped {
                let emitted = ZoneStopped::emit_for(&ctx, self.endpoint_id, |event| {
                    Ok(event.zone(zone)?.reason(reason)?.end()?)
                });
                if let Err(e) = emitted {
                    warn!("Failed to emit ZoneStopped: {:?}", e);
                }
            }
            for (zone, reason) in changes.triggered {
                let emitted = ZoneTriggered::emit_for(&ctx, self.endpoint_id, |event| {
                    Ok(event.zone(zone)?.reason(reason)?.end()?)
                });
                if let Err(e) = emitted {
                    warn!("Failed to emit ZoneTriggered: {:?}", e);
                }
            }

            select(
                self.activity_changed.wait(),
                Timer::at(changes.next.unwrap_or(Instant::MAX)),
            )
            .await;
        }
    }

    async fn max_user_defined_zones(&self, _ctx: impl ReadContext) -> Result<u8, Error> {
        Ok(self.config.max_user_defined_zones)
    }

    async fn max_zones(&self, _ctx: impl ReadContext) -> Result<u8, Error> {
        Ok(self.config.max_zones)
    }

    async fn sensitivity_max(&self, _ctx: impl ReadContext) -> Result<u8, Error> {
        Ok(self.config.sensitivity_max)
    }

    async fn sensitivity(&self, _ctx: impl ReadContext) -> Result<u8, Error> {
        if self.config.sensitivity_max == 0 {
            return Err(ErrorCode::AttributeNotFound.into());
        }
        self.ensure_seeded();
        Ok(self.state.lock(|cell| cell.borrow().sensitivity))
    }

    async fn set_sensitivity(&self, _ctx: impl WriteContext, value: u8) -> Result<(), Error> {
        if self.config.sensitivity_max == 0 {
            return Err(ErrorCode::AttributeNotFound.into());
        }
        if value < 1 || value > self.config.sensitivity_max {
            return Err(ErrorCode::ConstraintError.into());
        }
        self.hooks.set_sensitivity(value).await?;
        self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            s.sensitivity = value;
            s.seeded = true;
        });
        Ok(())
    }

    async fn two_d_cartesian_max<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: TwoDCartesianVertexStructBuilder<P>,
    ) -> Result<P, Error> {
        Ok(builder
            .x(self.config.two_d_cartesian_max.0)?
            .y(self.config.two_d_cartesian_max.1)?
            .end()?)
    }

    async fn zones<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<
            ZoneInformationStructArrayBuilder<P>,
            ZoneInformationStructBuilder<P>,
        >,
    ) -> Result<P, Error> {
        let snapshot = self.state.lock(|cell| cell.borrow().zones.clone());
        match builder {
            ArrayAttributeRead::ReadAll(mut b) => {
                for z in snapshot.iter() {
                    b = write_zone_info(b.push()?, z)?;
                }
                Ok(b.end()?)
            }
            ArrayAttributeRead::ReadOne(idx, b) => {
                let Some(z) = snapshot.get(idx as usize) else {
                    return Err(ErrorCode::ConstraintError.into());
                };
                write_zone_info(b, z)
            }
            ArrayAttributeRead::ReadNone(b) => Ok(b.end()?),
        }
    }

    async fn triggers<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<
            ZoneTriggerControlStructArrayBuilder<P>,
            ZoneTriggerControlStructBuilder<P>,
        >,
    ) -> Result<P, Error> {
        let snapshot = self.state.lock(|cell| cell.borrow().triggers.clone());
        match builder {
            ArrayAttributeRead::ReadAll(mut b) => {
                for t in snapshot.iter() {
                    b = write_trigger(b.push()?, t)?;
                }
                Ok(b.end()?)
            }
            ArrayAttributeRead::ReadOne(idx, b) => {
                let Some(t) = snapshot.get(idx as usize) else {
                    return Err(ErrorCode::ConstraintError.into());
                };
                write_trigger(b, t)
            }
            ArrayAttributeRead::ReadNone(b) => Ok(b.end()?),
        }
    }

    async fn handle_create_two_d_cartesian_zone<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: CreateTwoDCartesianZoneRequest<'_>,
        response: CreateTwoDCartesianZoneResponseBuilder<P>,
    ) -> Result<P, Error> {
        if !self.has_feature(decl::Feature::USER_DEFINED.bits()) {
            return Err(ErrorCode::InvalidAction.into());
        }

        let payload = request.zone()?;
        let (name, zone_use, vertices, color) = self.parse_zone_payload(&payload)?;

        if self.user_defined_zone_count() >= self.config.max_user_defined_zones as usize {
            return Err(ErrorCode::ResourceExhausted.into());
        }

        self.check_vertices(zone_use, &vertices, None)?;

        let zone = Zone {
            zone_id: self.alloc_zone_id(),
            zone_type: ZoneTypeEnum::TwoDCARTZone,
            zone_source: ZoneSourceEnum::User,
            name,
            zone_use,
            vertices,
            color,
        };
        let id = zone.zone_id;

        let pushed = self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            s.zones.push(zone.clone()).is_ok()
        });
        if !pushed {
            return Err(ErrorCode::ResourceExhausted.into());
        }

        if let Err(e) = self.hooks.zone_created(&zone).await {
            self.state.lock(|cell| {
                let mut s = cell.borrow_mut();
                s.zones.retain(|z| z.zone_id != id);
            });
            return Err(e.into());
        }
        ctx.notify_own_attr_changed(AttributeId::Zones as _);

        Ok(response.zone_id(id)?.end()?)
    }

    async fn handle_update_two_d_cartesian_zone(
        &self,
        ctx: impl InvokeContext,
        request: UpdateTwoDCartesianZoneRequest<'_>,
    ) -> Result<(), Error> {
        if !self.has_feature(decl::Feature::USER_DEFINED.bits()) {
            return Err(ErrorCode::InvalidAction.into());
        }

        let id = request.zone_id()?;
        let payload = request.zone()?;
        let (name, zone_use, vertices, color) = self.parse_zone_payload(&payload)?;

        let prior = self.state.lock(|cell| {
            cell.borrow()
                .zones
                .iter()
                .find(|z| z.zone_id == id)
                .cloned()
        });
        let Some(prior) = prior else {
            return Err(ErrorCode::NotFound.into());
        };
        if prior.zone_source != ZoneSourceEnum::User {
            return Err(ErrorCode::ConstraintError.into());
        }

        self.check_vertices(zone_use, &vertices, Some(id))?;

        let updated = Zone {
            zone_id: id,
            zone_type: prior.zone_type,
            zone_source: ZoneSourceEnum::User,
            name,
            zone_use,
            vertices,
            color,
        };

        let prev = self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            s.zones.iter().position(|z| z.zone_id == id).map(|i| {
                let prev = s.zones[i].clone();
                s.zones[i] = updated.clone();
                prev
            })
        });
        let Some(prev) = prev else {
            return Err(ErrorCode::NotFound.into());
        };

        if let Err(e) = self.hooks.zone_updated(&updated).await {
            self.state.lock(|cell| {
                let mut s = cell.borrow_mut();
                if let Some(i) = s.zones.iter().position(|z| z.zone_id == id) {
                    s.zones[i] = prev;
                }
            });
            return Err(e.into());
        }
        ctx.notify_own_attr_changed(AttributeId::Zones as _);
        Ok(())
    }

    async fn handle_remove_zone(
        &self,
        ctx: impl InvokeContext,
        request: RemoveZoneRequest<'_>,
    ) -> Result<(), Error> {
        let id = request.zone_id()?;

        let outcome = self.state.lock(|cell| {
            let s = cell.borrow();
            match s.zones.iter().find(|z| z.zone_id == id) {
                None => Err(ErrorCode::NotFound),
                Some(z) if z.zone_source != ZoneSourceEnum::User => Err(ErrorCode::ConstraintError),
                _ if s.triggers.iter().any(|t| t.zone_id == id) => Err(ErrorCode::InvalidInState),
                _ => Ok(()),
            }
        });
        outcome.map_err(Error::from)?;

        self.hooks.zone_removed(id).await?;

        self.state.lock(|cell| {
            cell.borrow_mut().zones.retain(|z| z.zone_id != id);
        });
        ctx.notify_own_attr_changed(AttributeId::Zones as _);
        Ok(())
    }

    async fn handle_create_or_update_trigger(
        &self,
        ctx: impl InvokeContext,
        request: CreateOrUpdateTriggerRequest<'_>,
    ) -> Result<(), Error> {
        let payload = request.trigger()?;
        let zone_id = payload.zone_id()?;
        let initial_duration = payload.initial_duration()?;
        let augmentation_duration = payload.augmentation_duration()?;
        let max_duration = payload.max_duration()?;
        let blind_duration = payload.blind_duration()?;
        let sensitivity = payload.sensitivity()?;

        if !(1..=u16::MAX as u32).contains(&initial_duration)
            || augmentation_duration > initial_duration
            || max_duration < initial_duration
        {
            return Err(ErrorCode::ConstraintError.into());
        }
        if let Some(s) = sensitivity {
            if s < 1 || s > self.config.sensitivity_max {
                return Err(ErrorCode::ConstraintError.into());
            }
        }

        let zone_use = self.state.lock(|cell| {
            cell.borrow()
                .zones
                .iter()
                .find(|z| z.zone_id == zone_id)
                .map(|z| z.zone_use)
        });
        match zone_use {
            None => return Err(ErrorCode::NotFound.into()),
            Some(ZoneUseEnum::Motion) => (),
            Some(_) => return Err(ErrorCode::ConstraintError.into()),
        }

        let trigger = Trigger {
            zone_id,
            initial_duration,
            augmentation_duration,
            max_duration,
            blind_duration,
            sensitivity,
        };

        let prev = self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            if let Some(t) = s.triggers.iter_mut().find(|t| t.zone_id == zone_id) {
                Ok(Some(core::mem::replace(t, trigger)))
            } else {
                s.triggers.push(trigger).map(|_| None)
            }
        });
        let Ok(prev) = prev else {
            return Err(ErrorCode::ResourceExhausted.into());
        };

        if let Err(e) = self.hooks.trigger_set(&trigger).await {
            self.state.lock(|cell| {
                let mut s = cell.borrow_mut();
                match prev {
                    Some(prev) => {
                        if let Some(t) = s.triggers.iter_mut().find(|t| t.zone_id == zone_id) {
                            *t = prev;
                        }
                    }
                    None => s.triggers.retain(|t| t.zone_id != zone_id),
                }
            });
            return Err(e.into());
        }
        ctx.notify_own_attr_changed(AttributeId::Triggers as _);
        Ok(())
    }

    async fn handle_remove_trigger(
        &self,
        ctx: impl InvokeContext,
        request: RemoveTriggerRequest<'_>,
    ) -> Result<(), Error> {
        let zone_id = request.zone_id()?;
        let existed = self
            .state
            .lock(|cell| cell.borrow().triggers.iter().any(|t| t.zone_id == zone_id));
        if !existed {
            return Err(ErrorCode::NotFound.into());
        }
        self.hooks.trigger_removed(zone_id).await?;
        self.state.lock(|cell| {
            let mut s = cell.borrow_mut();
            s.triggers.retain(|t| t.zone_id != zone_id);
        });
        self.forget_activity(zone_id);
        ctx.notify_own_attr_changed(AttributeId::Triggers as _);
        Ok(())
    }
}

// -----------------------------------------------------------------------
// Local helpers
// -----------------------------------------------------------------------

fn secs(secs: u32) -> Duration {
    Duration::from_secs(u64::from(secs))
}

/// Whether the polygon with these vertices touches or crosses itself, which includes
/// a vertex given twice, and three vertices on one line.
fn self_intersecting(vertices: &[(u16, u16)]) -> bool {
    let n = vertices.len();

    if (0..n).any(|i| vertices[i + 1..].contains(&vertices[i])) {
        return true;
    }

    if n == 3 {
        return orientation(vertices[0], vertices[1], vertices[2]) == 0;
    }

    // With more than three distinct vertices, two neighbouring edges can only overlap
    // when one of them also meets an edge that is not its neighbour
    let edge = |i: usize| (vertices[i], vertices[(i + 1) % n]);
    (0..n).any(|i| {
        (i + 2..n)
            .filter(|&j| (j + 1) % n != i)
            .any(|j| segments_intersect(edge(i), edge(j)))
    })
}

/// Which side of the line from `p` to `q` point `r` is on: the sign of the cross product
/// of `p -> q` and `p -> r`, 0 when the three points are on one line.
fn orientation(p: (u16, u16), q: (u16, u16), r: (u16, u16)) -> i64 {
    let d = |a: u16, b: u16| i64::from(a) - i64::from(b);

    (d(q.0, p.0) * d(r.1, p.1) - d(q.1, p.1) * d(r.0, p.0)).signum()
}

/// Whether segments `p1 q1` and `p2 q2` have a point in common.
fn segments_intersect(
    (p1, q1): ((u16, u16), (u16, u16)),
    (p2, q2): ((u16, u16), (u16, u16)),
) -> bool {
    // Whether `r`, on the line through `p` and `q`, is between them
    let between = |p: (u16, u16), q: (u16, u16), r: (u16, u16)| {
        (p.0.min(q.0)..=p.0.max(q.0)).contains(&r.0) && (p.1.min(q.1)..=p.1.max(q.1)).contains(&r.1)
    };

    let o1 = orientation(p1, q1, p2);
    let o2 = orientation(p1, q1, q2);
    let o3 = orientation(p2, q2, p1);
    let o4 = orientation(p2, q2, q1);

    o1 * o2 < 0 && o3 * o4 < 0
        || o1 == 0 && between(p1, q1, p2)
        || o2 == 0 && between(p1, q1, q2)
        || o3 == 0 && between(p2, q2, p1)
        || o4 == 0 && between(p2, q2, q1)
}

fn write_zone_info<P: TLVBuilderParent, const NV: usize>(
    builder: ZoneInformationStructBuilder<P>,
    z: &Zone<NV>,
) -> Result<P, Error> {
    let b = builder
        .zone_id(z.zone_id)?
        .zone_type(z.zone_type)?
        .zone_source(z.zone_source)?;
    // The 2-D Cartesian zone payload is an OptionalBuilder; for
    // ZoneTypeEnum::TwoDCARTZone we always emit it.
    Ok(b.two_d_cartesian_zone()?
        .with_some_if(z.zone_type == ZoneTypeEnum::TwoDCARTZone, |zone_b| {
            let zone_b = zone_b.name(z.name.as_str())?.r#use(z.zone_use)?;
            let mut va = zone_b.vertices()?;
            for (x, y) in z.vertices.iter().copied() {
                va = va.push()?.x(x)?.y(y)?.end()?;
            }
            let zone_b = va.end()?;
            zone_b.color(z.color.as_ref().map(|c| c.as_str()))?.end()
        })?
        .end()?)
}

fn write_trigger<P: TLVBuilderParent>(
    builder: ZoneTriggerControlStructBuilder<P>,
    t: &Trigger,
) -> Result<P, Error> {
    Ok(builder
        .zone_id(t.zone_id)?
        .initial_duration(t.initial_duration)?
        .augmentation_duration(t.augmentation_duration)?
        .max_duration(t.max_duration)?
        .blind_duration(t.blind_duration)?
        .sensitivity(t.sensitivity)?
        .end()?)
}

#[cfg(test)]
mod tests {
    use crate::utils::timers::Instant;

    use super::{
        self_intersecting, State, Trigger, ZoneEventStoppedReasonEnum, ZoneEventTriggeredReasonEnum,
    };

    const ZONE: u16 = 7;
    const MOTION: ZoneEventTriggeredReasonEnum = ZoneEventTriggeredReasonEnum::Motion;

    fn state(initial: u32, augmentation: u32, max: u32, blind: u32) -> State<1, 3, 1> {
        let mut state = State::new();
        state
            .triggers
            .push(Trigger {
                zone_id: ZONE,
                initial_duration: initial,
                augmentation_duration: augmentation,
                max_duration: max,
                blind_duration: blind,
                sensitivity: None,
            })
            .unwrap();
        state
    }

    fn at(secs: u64) -> Instant {
        Instant::from_secs(1000 + secs)
    }

    fn detect(state: &mut State<1, 3, 1>) {
        state.detected.push((ZONE, MOTION)).unwrap();
    }

    #[test]
    fn a_detection_triggers_then_stops_and_blinds() {
        let mut state = state(5, 2, 20, 10);

        detect(&mut state);
        let changes = state.advance(at(0));
        assert_eq!(changes.triggered.as_slice(), &[(ZONE, MOTION)]);
        assert_eq!(changes.next, Some(at(5)));

        assert!(state.advance(at(4)).stopped.is_empty());

        let changes = state.advance(at(5));
        assert_eq!(
            changes.stopped.as_slice(),
            &[(ZONE, ZoneEventStoppedReasonEnum::ActionStopped)]
        );
        assert_eq!(changes.next, Some(at(15)));

        // Blind: nothing triggers it.
        detect(&mut state);
        assert!(state.advance(at(10)).triggered.is_empty());

        // Seeing again.
        detect(&mut state);
        assert_eq!(
            state.advance(at(15)).triggered.as_slice(),
            &[(ZONE, MOTION)]
        );
    }

    #[test]
    fn detections_extend_the_triggering_as_the_spec_says() {
        let mut state = state(5, 3, 30, 0);

        detect(&mut state);
        state.advance(at(0));

        // The first further detection extends it, to 8 s.
        detect(&mut state);
        assert_eq!(state.advance(at(1)).next, Some(at(8)));

        // Not again before the 5 s it had before.
        detect(&mut state);
        assert_eq!(state.advance(at(4)).next, Some(at(8)));

        // Past them, it does: to 11 s.
        detect(&mut state);
        assert_eq!(state.advance(at(6)).next, Some(at(11)));

        let changes = state.advance(at(11));
        assert_eq!(
            changes.stopped.as_slice(),
            &[(ZONE, ZoneEventStoppedReasonEnum::ActionStopped)]
        );
        // No blind period: it is done with.
        assert_eq!(changes.next, None);
    }

    #[test]
    fn a_triggering_extended_past_its_maximum_times_out() {
        let mut state = state(5, 10, 8, 0);

        detect(&mut state);
        state.advance(at(0));
        detect(&mut state);
        assert_eq!(state.advance(at(1)).next, Some(at(8)));

        assert_eq!(
            state.advance(at(8)).stopped.as_slice(),
            &[(ZONE, ZoneEventStoppedReasonEnum::Timeout)]
        );
    }

    #[test]
    fn a_zone_without_a_trigger_ignores_activity() {
        let mut state = State::<1, 3, 1>::new();

        detect(&mut state);
        let changes = state.advance(at(0));
        assert!(changes.triggered.is_empty());
        assert_eq!(changes.next, None);
    }

    #[test]
    fn simple_polygons_do_not_intersect_themselves() {
        assert!(!self_intersecting(&[(0, 0), (4, 0), (0, 4)]));
        assert!(!self_intersecting(&[(0, 0), (4, 0), (4, 4), (0, 4)]));
        // Concave
        assert!(!self_intersecting(&[
            (0, 0),
            (4, 0),
            (4, 4),
            (2, 1),
            (0, 4)
        ]));
        // With three vertices on one line, which is allowed beyond a triangle
        assert!(!self_intersecting(&[
            (0, 0),
            (2, 0),
            (4, 0),
            (4, 4),
            (0, 4)
        ]));
        assert!(!self_intersecting(&[
            (0, 0),
            (u16::MAX, 0),
            (u16::MAX, u16::MAX),
            (0, u16::MAX)
        ]));
    }

    #[test]
    fn self_intersecting_polygons_are_found() {
        // Three vertices on one line
        assert!(self_intersecting(&[(0, 0), (2, 2), (4, 4)]));
        // A vertex given twice
        assert!(self_intersecting(&[(0, 0), (4, 0), (4, 4), (0, 0), (0, 4)]));
        // A bow tie
        assert!(self_intersecting(&[(0, 0), (4, 4), (4, 0), (0, 4)]));
        // A star
        assert!(self_intersecting(&[(2, 0), (3, 4), (0, 1), (4, 1), (1, 4)]));
        // A vertex on an edge that is not its neighbour
        assert!(self_intersecting(&[(0, 0), (4, 0), (4, 4), (2, 0)]));
        // Edges that overlap
        assert!(self_intersecting(&[(0, 0), (4, 0), (2, 0), (2, 4)]));
    }
}
