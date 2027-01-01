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

//! This module contains the implementation of the General Diagnostics cluster and its handler.

use core::fmt::Debug;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::num::NonZeroU8;

use crate::dm::ImStats;
use crate::dm::{ArrayAttributeRead, Cluster, Dataver, DmError, InvokeContext, ReadContext};
use crate::im::ImStatusErrorCode;
use bitflags::bitflags;

use crate::tlv::{Nullable, Octets, TLVBuilder, TLVBuilderParent, ToTLVArrayBuilder, ToTLVBuilder};
use crate::utils::epoch::MATTER_EPOCH_SECS;
use crate::utils::sync::MaybeSendSync;
use crate::utils::timers::Instant;
use crate::{with, BootReason as NodeBootReason, Matter};

pub use crate::dm::clusters::decl::general_diagnostics::*;

/// A structure describing the network interface info as returned by the `GenDiag` trait.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NetifInfo<'a> {
    /// The name of the network interface.
    pub name: &'a str,
    /// Whether the network interface is operational from the POV of Matter.
    /// I.e. the node is advertising itself operationally on this interface.
    pub operational: bool,
    /// Whether any Ipv4 off-premise services used by the node are reachable on this interface.
    /// `None` if the node does not use such services or it is unclear if these are reachable.
    pub offprem_svc_reachable_ipv4: Option<bool>,
    /// Whether any Ipv6 off-premise services used by the node are reachable on this interface.
    /// `None` if the node does not use such services or it is unclear if these are reachable.
    pub offprem_svc_reachable_ipv6: Option<bool>,
    /// The hardware address of the network interface: the 8-byte extended
    /// address of a Thread interface, else a 6-byte MAC in the first 6 bytes
    /// (the last two zero).
    pub hw_addr: &'a [u8; 8],
    /// The IPv4 addresses assigned to the network interface.
    pub ipv4_addrs: &'a [Ipv4Addr],
    /// The IPv6 addresses assigned to the network interface.
    pub ipv6_addrs: &'a [Ipv6Addr],
    /// The type of the network interface.
    pub netif_type: InterfaceTypeEnum,
    /// The index of the network interface.
    /// Might not be available on all platforms.
    pub netif_index: u32,
}

impl NetifInfo<'_> {
    /// The hardware address as reported: all 8 bytes for Thread, the 6-byte MAC
    /// otherwise.
    pub fn hardware_address(&self) -> &[u8] {
        if self.netif_type == InterfaceTypeEnum::Thread {
            self.hw_addr
        } else {
            &self.hw_addr[..6]
        }
    }

    /// Read the network interface info into the given `NetworkInterfaceBuilder`.
    fn read_into<P: TLVBuilderParent>(
        &self,
        builder: NetworkInterfaceBuilder<P>,
    ) -> Result<P, DmError> {
        Ok(builder
            .name(self.name)?
            .is_operational(self.operational)?
            .off_premise_services_reachable_i_pv_4(Nullable::new(self.offprem_svc_reachable_ipv4))?
            .off_premise_services_reachable_i_pv_6(Nullable::new(self.offprem_svc_reachable_ipv6))?
            .hardware_address(Octets::new(self.hardware_address()))?
            .i_pv_4_addresses()?
            .with(|mut builder| {
                for addr in self.ipv4_addrs {
                    builder = builder.push(Octets::new(&addr.octets()))?;
                }

                builder.end()
            })?
            .i_pv_6_addresses()?
            .with(|mut builder| {
                for addr in self.ipv6_addrs {
                    builder = builder.push(Octets::new(&addr.octets()))?;
                }

                builder.end()
            })?
            .r#type(self.netif_type)?
            .end()?)
    }
}

/// Re-exported for convenience: `DeviceLoad` is owned by the Interaction Model,
/// which is where the subscription figures come from and which assembles the
/// whole struct, but it is reported through this cluster. The message counters
/// within it are tracked one layer down, by the transport.
pub use crate::dm::DeviceLoad;

bitflags! {
    /// The hardware faults currently active on the device, one bit per
    /// [`HardwareFaultEnum`]: bit *n* is set iff the fault with
    /// discriminant *n* is active.
    #[derive(Default, Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct HardwareFaults: u16 {
        /// `HardwareFaultEnum::Unspecified`
        const UNSPECIFIED = 0x0001;
        /// `HardwareFaultEnum::Radio`
        const RADIO = 0x0002;
        /// `HardwareFaultEnum::Sensor`
        const SENSOR = 0x0004;
        /// `HardwareFaultEnum::ResettableOverTemp`
        const RESETTABLE_OVER_TEMP = 0x0008;
        /// `HardwareFaultEnum::NonResettableOverTemp`
        const NON_RESETTABLE_OVER_TEMP = 0x0010;
        /// `HardwareFaultEnum::PowerSource`
        const POWER_SOURCE = 0x0020;
        /// `HardwareFaultEnum::VisualDisplayFault`
        const VISUAL_DISPLAY_FAULT = 0x0040;
        /// `HardwareFaultEnum::AudioOutputFault`
        const AUDIO_OUTPUT_FAULT = 0x0080;
        /// `HardwareFaultEnum::UserInterfaceFault`
        const USER_INTERFACE_FAULT = 0x0100;
        /// `HardwareFaultEnum::NonVolatileMemoryError`
        const NON_VOLATILE_MEMORY_ERROR = 0x0200;
        /// `HardwareFaultEnum::TamperDetected`
        const TAMPER_DETECTED = 0x0400;
    }
}

impl From<HardwareFaultEnum> for HardwareFaults {
    fn from(fault: HardwareFaultEnum) -> Self {
        Self::from_bits_retain(1 << fault as u16)
    }
}

/// Every hardware fault, in `HardwareFaultEnum` discriminant order
/// (the order faults are reported).
const HARDWARE_FAULTS: [HardwareFaultEnum; 11] = [
    HardwareFaultEnum::Unspecified,
    HardwareFaultEnum::Radio,
    HardwareFaultEnum::Sensor,
    HardwareFaultEnum::ResettableOverTemp,
    HardwareFaultEnum::NonResettableOverTemp,
    HardwareFaultEnum::PowerSource,
    HardwareFaultEnum::VisualDisplayFault,
    HardwareFaultEnum::AudioOutputFault,
    HardwareFaultEnum::UserInterfaceFault,
    HardwareFaultEnum::NonVolatileMemoryError,
    HardwareFaultEnum::TamperDetected,
];

/// A trait to which the system implementation of the General Diagnostics Matter cluster
/// delegates for information.
pub trait GenDiag: MaybeSendSync {
    /// Whether the test event triggers are enabled.
    /// Check the Matter Core spec for more info.
    fn test_event_triggers_enabled(&self) -> Result<bool, DmError>;

    /// Trigger a test event.
    /// Check the Matter Core spec for more info.
    fn test_event_trigger(&self, key: &[u8], trigger: u64) -> Result<(), DmError>;

    /// The hardware faults currently active on the device.
    ///
    /// Each fault is reported at most once: the returned [`HardwareFaults`]
    /// bitset has one bit per fault, so duplicates are impossible by
    /// construction. The default reports no faults, matching devices that
    /// do not track hardware faults; implementations with a real fault
    /// source override this to surface them in the `ActiveHardwareFaults`
    /// attribute. Implementations whose fault source can fail may return
    /// an error rather than reporting incorrect faults.
    ///
    /// When the set of active faults changes, the application must call
    /// `notify_attr_changed` (endpoint 0, General Diagnostics,
    /// `ActiveHardwareFaults`) — otherwise subscribers get no report and
    /// the data version does not change.
    fn active_hardware_faults(&self) -> Result<HardwareFaults, DmError> {
        Ok(HardwareFaults::empty())
    }
}

impl<T> GenDiag for &T
where
    T: GenDiag,
{
    fn test_event_triggers_enabled(&self) -> Result<bool, DmError> {
        (**self).test_event_triggers_enabled()
    }

    fn test_event_trigger(&self, key: &[u8], trigger: u64) -> Result<(), DmError> {
        (**self).test_event_trigger(key, trigger)
    }

    fn active_hardware_faults(&self) -> Result<HardwareFaults, DmError> {
        (**self).active_hardware_faults()
    }
}

/// A default implementation of the `GenDiag` trait, suitable as a stand-in
/// for devices that don't have a more sophisticated diagnostics source.
///
/// `uptime_ms` is backed by `crate::utils::timers::Instant::now()`, which by
/// construction counts ticks since system boot — exactly the "uptime"
/// semantics the spec asks for, and what `TimeSnapshot::SystemTimeMs` needs
/// to advance with real wall time between calls.
impl GenDiag for () {
    fn test_event_triggers_enabled(&self) -> Result<bool, DmError> {
        Ok(false)
    }

    fn test_event_trigger(&self, _key: &[u8], _trigger: u64) -> Result<(), DmError> {
        Err(ImStatusErrorCode::ConstraintError.into())
    }
}

pub trait NetifDiag: MaybeSendSync {
    /// Iterate over the network interfaces and call the given function for each of them.
    /// Call the function with `None` at the end.
    fn netifs(&self, f: &mut dyn FnMut(&NetifInfo) -> Result<(), DmError>) -> Result<(), DmError>;
}

impl<T> NetifDiag for &T
where
    T: NetifDiag,
{
    fn netifs(&self, f: &mut dyn FnMut(&NetifInfo) -> Result<(), DmError>) -> Result<(), DmError> {
        (*self).netifs(f)
    }
}

/// A dummy implementation of the `NetifDiag` trait.
impl NetifDiag for () {
    fn netifs(&self, _f: &mut dyn FnMut(&NetifInfo) -> Result<(), DmError>) -> Result<(), DmError> {
        Ok(())
    }
}

/// The system implementation of a handler for the General Diagnostics Matter cluster.
#[derive(Clone)]
pub struct GenDiagHandler<'a> {
    dataver: Dataver,
    matter: &'a Matter<'a>,
    diag: &'a dyn GenDiag,
    netif_diag: &'a dyn NetifDiag,
}

impl<'a> GenDiagHandler<'a> {
    /// Create a new instance of `GenDiagHandler` with the given `Dataver`,
    /// reporting the boot data of `matter`.
    pub const fn new(
        dataver: Dataver,
        matter: &'a Matter<'a>,
        diag: &'a dyn GenDiag,
        netif_diag: &'a dyn NetifDiag,
    ) -> Self {
        Self {
            dataver,
            matter,
            diag,
            netif_diag,
        }
    }

    /// Adapt the handler instance to the generic `rs-matter` `Handler` trait
    pub const fn adapt(self) -> HandlerAdaptor<Self> {
        HandlerAdaptor(self)
    }
}

impl ClusterHandler for GenDiagHandler<'_> {
    const CLUSTER: Cluster<'static> = FULL_CLUSTER
        // Expose `UpTime` (optional in spec) so `TC_DGGEN_2_4` can read it,
        // and accept the `TimeSnapshot` command which is required by the
        // same test (returns SystemTimeMs from `GenDiag::uptime_ms` and a
        // null PosixTimeMs when no Time Synchronization cluster is present).
        //
        // `DeviceLoadStatus` is new in Matter 1.6 and its conformance is
        // `Rev >= v3`, i.e. mandatory from cluster revision 3 - which this
        // cluster now is - so `TC_IDM_10_2` fails if it is absent. The IDL
        // renders it `optional` (it cannot express revision-conditional
        // conformance), hence it has to be listed explicitly here.
        //
        // `TotalOperationalHours` and `BootReason` are kept by `Matter`.
        //
        // `ActiveHardwareFaults` is served from the `GenDiag` fault hook
        // (empty by default). The fault-change events are not emitted:
        // nothing here tracks transitions, only the current set.
        //
        // Of the events, only `BootReason` is emitted.
        .with_attrs(with!(
            required;
            AttributeId::UpTime
                | AttributeId::TotalOperationalHours
                | AttributeId::BootReason
                | AttributeId::ActiveHardwareFaults
                | AttributeId::DeviceLoadStatus
        ))
        .with_cmds(with!(CommandId::TestEventTrigger | CommandId::TimeSnapshot))
        .with_events(with!(EventId::BootReason));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn network_interfaces<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<NetworkInterfaceArrayBuilder<P>, NetworkInterfaceBuilder<P>>,
    ) -> Result<P, DmError> {
        match builder {
            ArrayAttributeRead::ReadAll(builder) => {
                let mut builder = Some(builder);
                self.netif_diag.netifs(&mut |netif| {
                    builder = Some(netif.read_into(unwrap!(builder.take()).push()?)?);

                    Ok(())
                })?;

                Ok(builder.take().unwrap().end()?)
            }
            ArrayAttributeRead::ReadOne(index, builder) => {
                let mut builder = Some(builder);
                let mut parent_builder = None;
                let mut current = 0;

                self.netif_diag.netifs(&mut |netif| {
                    if current == index as usize {
                        parent_builder = Some(netif.read_into(unwrap!(builder.take()))?);
                    }

                    current += 1;

                    Ok(())
                })?;

                parent_builder
                    .take()
                    .ok_or_else(|| ImStatusErrorCode::ConstraintError.into())
            }
            ArrayAttributeRead::ReadNone(builder) => Ok(builder.end()?),
        }
    }

    fn active_hardware_faults<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<
            ToTLVArrayBuilder<P, HardwareFaultEnum>,
            ToTLVBuilder<P, HardwareFaultEnum>,
        >,
    ) -> Result<P, DmError> {
        let faults = self.diag.active_hardware_faults()?;

        match builder {
            ArrayAttributeRead::ReadAll(mut builder) => {
                for fault in HARDWARE_FAULTS {
                    if faults.contains(fault.into()) {
                        builder = builder.push(&fault)?;
                    }
                }

                Ok(builder.end()?)
            }
            ArrayAttributeRead::ReadOne(mut index, builder) => {
                for fault in HARDWARE_FAULTS {
                    if faults.contains(fault.into()) {
                        if index == 0 {
                            return Ok(builder.set(&fault)?);
                        }

                        index -= 1;
                    }
                }

                Err(ImStatusErrorCode::ConstraintError.into())
            }
            ArrayAttributeRead::ReadNone(builder) => Ok(builder.end()?),
        }
    }

    fn reboot_count(&self, _ctx: impl ReadContext) -> Result<u16, DmError> {
        Ok(self.matter.reboot_count())
    }

    fn up_time(&self, _ctx: impl ReadContext) -> Result<u64, DmError> {
        Ok(Instant::now().as_secs())
    }

    fn total_operational_hours(&self, _ctx: impl ReadContext) -> Result<u32, DmError> {
        Ok(self.matter.total_operational_hours())
    }

    fn boot_reason(&self, _ctx: impl ReadContext) -> Result<BootReasonEnum, DmError> {
        Ok(boot_reason_to_cluster(self.matter.boot_reason()))
    }

    fn device_load_status<P: TLVBuilderParent>(
        &self,
        ctx: impl ReadContext,
        builder: DeviceLoadStructBuilder<P>,
    ) -> Result<P, DmError> {
        // `CurrentSubscriptionsForFabric` is relative to the reading subject, so
        // hand its fabric down. `fab_idx` is 0 when the read arrives over a
        // non-fabric-scoped (e.g. PASE) session.
        let load = ctx
            .im_stats()
            .device_load(NonZeroU8::new(ctx.attr().fab_idx));

        Ok(builder
            .current_subscriptions(load.current_subscriptions)?
            .current_subscriptions_for_fabric(load.current_subscriptions_for_fabric)?
            .total_subscriptions_established(load.total_subscriptions_established)?
            .total_interaction_model_messages_sent(load.total_im_messages_sent)?
            .total_interaction_model_messages_received(load.total_im_messages_received)?
            .end()?)
    }

    fn test_event_triggers_enabled(&self, _ctx: impl ReadContext) -> Result<bool, DmError> {
        self.diag.test_event_triggers_enabled()
    }

    fn handle_test_event_trigger(
        &self,
        _ctx: impl InvokeContext,
        request: TestEventTriggerRequest<'_>,
    ) -> Result<(), DmError> {
        let key = request.enable_key()?.0;
        let trigger = request.event_trigger()?;

        self.diag.test_event_trigger(key, trigger)
    }

    fn handle_time_snapshot<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        response: TimeSnapshotResponseBuilder<P>,
    ) -> Result<P, DmError> {
        let system_time_ms = Instant::now().as_millis();

        // `PosixTimeMs` (Matter Core spec): SHALL be null only
        // when the device doesn't support the TimeSynchronization cluster
        // (we do) or when its `UTCTime` attribute is null. We read the
        // Matter-wide current UTC time directly from `Matter::utc_time`
        // and convert (Matter-epoch microseconds) → POSIX-epoch ms.
        let posix_time_ms = Nullable::new(
            ctx.utc_time()
                .reliable()
                .map(|us| us / 1000)
                .map(|ms| ms.saturating_add(MATTER_EPOCH_SECS.saturating_mul(1000))),
        );

        Ok(response
            .system_time_ms(system_time_ms)?
            .posix_time_ms(posix_time_ms)?
            .end()?)
    }

    fn handle_payload_test_request<P: TLVBuilderParent>(
        &self,
        _ctx: impl InvokeContext,
        _request: PayloadTestRequestRequest<'_>,
        _response: PayloadTestResponseBuilder<P>,
    ) -> Result<P, DmError> {
        Err(ImStatusErrorCode::UnsupportedCommand.into())
    }
}

impl Debug for GenDiagHandler<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GenDiagHandler")
            .field("dataver", &self.dataver)
            .finish()
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for GenDiagHandler<'_> {
    fn format(&self, fmt: defmt::Formatter) {
        defmt::write!(fmt, "GenDiagHandler {{ dataver: {} }}", self.dataver);
    }
}

/// Convert a boot reason of the node to the cluster's one
fn boot_reason_to_cluster(reason: NodeBootReason) -> BootReasonEnum {
    match reason {
        NodeBootReason::Unspecified => BootReasonEnum::Unspecified,
        NodeBootReason::PowerOnReboot => BootReasonEnum::PowerOnReboot,
        NodeBootReason::BrownOutReset => BootReasonEnum::BrownOutReset,
        NodeBootReason::SoftwareWatchdogReset => BootReasonEnum::SoftwareWatchdogReset,
        NodeBootReason::HardwareWatchdogReset => BootReasonEnum::HardwareWatchdogReset,
        NodeBootReason::SoftwareUpdateCompleted => BootReasonEnum::SoftwareUpdateCompleted,
        NodeBootReason::SoftwareReset => BootReasonEnum::SoftwareReset,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A diagnostics source with two active hardware faults.
    struct FaultyDiag;

    impl GenDiag for FaultyDiag {
        fn test_event_triggers_enabled(&self) -> Result<bool, DmError> {
            Ok(false)
        }

        fn test_event_trigger(&self, _key: &[u8], _trigger: u64) -> Result<(), DmError> {
            Err(ImStatusErrorCode::ConstraintError.into())
        }

        fn active_hardware_faults(&self) -> Result<HardwareFaults, DmError> {
            Ok(HardwareFaults::SENSOR | HardwareFaults::POWER_SOURCE)
        }
    }

    #[test]
    fn active_hardware_faults_is_advertised() {
        assert!(
            GenDiagHandler::CLUSTER
                .attributes
                .iter()
                .any(|attr| attr.id == AttributeId::ActiveHardwareFaults as _),
            "ActiveHardwareFaults must be in the served cluster"
        );
    }

    #[test]
    fn fault_hook_defaults_to_no_faults_and_forwards_through_refs() {
        // Default impl (via `()`): no faults.
        assert_eq!(
            GenDiag::active_hardware_faults(&()).unwrap(),
            HardwareFaults::empty()
        );

        let faulty = FaultyDiag;
        let expected = HardwareFaults::SENSOR | HardwareFaults::POWER_SOURCE;

        // Direct impl.
        assert_eq!(faulty.active_hardware_faults().unwrap(), expected);

        // Through the blanket `impl GenDiag for &T`: calling on `&&FaultyDiag`
        // resolves to the `&T` impl (a plain `&dyn GenDiag` call would go
        // through the vtable of the underlying impl instead).
        let wrapped = &faulty;
        assert_eq!(GenDiag::active_hardware_faults(&wrapped).unwrap(), expected);

        // Through `&dyn GenDiag`, as handlers store it.
        let dyn_diag: &dyn GenDiag = &faulty;
        assert_eq!(dyn_diag.active_hardware_faults().unwrap(), expected);
    }
}
