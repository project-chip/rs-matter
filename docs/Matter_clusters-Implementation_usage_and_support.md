# Matter Clusters - Implementation, Usage and Support

Matter clusters vary in their complexity and hence different implementation patterns have been developed to address different levels of complexity. What follows is a description of the different patterns, when to use them, how to implement them (for SDK contributors) and how to use them (for SDK consumers). A summary detailing the patterns used for different clusters is also provided.

Note: `rs-matter` is still evolving and hence there may be needs that are not met by the patterns discussed here.

# Implementation patterns

`rs-matter` utilises the Interface Definition Language (IDL) to auto-generate all Matter data types and traits for commands. This is the basis of all cluster implementation patterns discussed below.

## Pattern A: Simple Handler

**When to use**: Clusters with no spec-defined logic, purely data-driven, no interdependencies.

**Characteristics**:
- Read-only or simple read/write attributes
- No complex state management
- No coupling with other clusters
- Examples: AirQuality, most measurement clusters

### Implementation

The SDK supports all clusters in this way and does not require any further implementation.

### Usage

1. Import the auto-generated cluster data types and traits from the `rs_matter::dm::clusters::decl::*` sub-modules.
2. Implement the `<cluster>::ClusterHandler` trait on a `<Cluster>Handler` struct or the `<cluster>::AsyncClusterHandler` trait on a `<Cluster>Handler` for handlers that need asynchrony. See code snippet below.
3. Instantiate the `<Cluster>Handler` struct and chain it to the endpoint handler.

```rust
use rs_matter;
use rs_matter::dm::clusters::decl::air_quality::*;

struct AirQualityHandler {
    sensor: SensorInterface, // Mock interface
}

impl air_quality::ClusterHandler for AirQualityHandler {
    const CLUSTER: rs_matter::dm::Cluster<'static> = air_quality::FULL_CLUSTER
        .with_revision(1)
        .with_attrs(with!(
            required;
            air_quality::AttributeId::AirQuality
        ));

	fn air_quality(&self, _ctx: impl ReadContext) -> Result<AirQualityEnum, DmError> {
        Ok(self.sensor.read_aqi())
    }

	// ...
}

fn main() {
	// Instantiate cluster handler
	let air_quality_handler = AirQualityHandler { sensor: SensorInterface::new() };

	// Build endpoint handler for device clusters
	let device_handler = EmptyHandler
		.chain(
			|e, c| e == 1 && c == AirQualityHandler::CLUSTER.id,
			air_quality::HandlerAdaptor(air_quality_handler),
		)
		// Continue chaining device clusters
}
```

## Pattern B: Implemented Handler

**When to use**:
- No device specific logic. Most often the case for certain system clusters like AccessControl, Descriptor and others.
- The Matter spec defines complex command logic (e.g., state machines, timing requirements)
- The cluster has side effects beyond simple attribute updates
- There are validation rules that must be enforced consistently
- No coupling with other clusters

The Simple Handler pattern works for all clusters, however, some clusters define complex Matter logic which would have to be implemented by every consumer. For these clusters, `rs-matter` implements a `<Cluster>Handler` struct matching the cluster name, e.g. `OnOffHandler`.  This struct implements the corresponding `<Cluster>Handler` trait with all the Matter spec-defined logic.

### Implementation

1. Implement the cluster in `rs-matter-dm/src/clusters`, similar to the usage instructions in **A**.

![Pattern B](assets/pattern_B.png)

_Fig 1: Representative UML diagram for Pattern B_

### Usage

1. `use rs_matter::dm::clusters::<cluster>::{<Cluster>Handler}`;
2. Instantiate the `<Cluster>Handler` struct and chain it to the endpoint handler.

```rust
use rs_matter::dm::clusters::desc::DescHandler;

fn main() {
	// Instantiate cluster handler
	let descriptor_handler = DescHandler::new();

	// Build endpoint handler for device clusters
	let device_handler = EmptyHandler
		.chain(
			|e, c| e == 1 && c == DescHandler::CLUSTER.id,
			Async(descriptor_handler.adapt()),
		)
		// Continue chaining device clusters
}
```

## Pattern B1: Hooks-Based Handler

**When to use**:
- Device specific logic is required
- The Matter spec defines complex command logic (e.g., state machines, timing requirements)
- The cluster has side effects beyond simple attribute updates
- There are validation rules that must be enforced consistently
- No coupling with other clusters

On top of pattern B, this pattern provides a `<Cluster>Hooks` trait, delegating business logic implementation to the SDK consumer. For example; a method to switch the device on or off. Attributes that require persistence are also delegated to the SDK consumer, allowing them to use their own persistence strategy.

### Implementation

1.  Follow all instruction for pattern B.
2. Implement a `<Cluster>Hooks` trait for delegating business logic implementation to the SDK consumer.
3. A method of the trait that can fail returns `DmError`, which the handler passes on. The implementation then picks the status that the client gets, e.g. `Err(ImStatusErrorCode::ResourceExhausted.into())`, or one that only this cluster has, e.g. `Err(StatusCodeEnum::InvalidURL.into())`.

![Pattern B1](assets/pattern_B1.png)

_Fig 2: Representative UML diagram for Pattern B1_

### Usage

1. `use rs_matter::dm::clusters::<cluster>::{<Cluster>Handler, <Cluster>Hooks};`
2. Implement `<Cluster>Hooks` for a `DeviceLogic` struct.
3. Instantiate the `<Cluster>Handler` struct with the `DeviceLogic` struct and chain it to the endpoint handler.

```rust
use rs_matter::dm::clusters::app::fan_control::{
    self, CurrentSpeed, FanControlHandler, FanControlHooks, FanModeSequenceEnum, FanSetting,
    Feature,
};
use rs_matter::dm::DmError;

// Create device logic functionality
struct FanDeviceLogic {
    // Mock controller
    fan_controller: FanController,
}

impl FanDeviceLogic {
    pub fn new() -> Self {
        Self {
            fan_controller: FanController::new(),
        }
    }
}

// Implement the Hooks trait
impl FanControlHooks for FanDeviceLogic {
    // Set the cluster configuration: the features, and the attributes and
    // commands they add
    const CLUSTER: rs_matter::dm::Cluster<'static> = fan_control::FULL_CLUSTER
        .with_revision(6)
        .with_features(Feature::MULTI_SPEED.bits() | Feature::AUTO.bits())
        .with_attrs(with!(
            required;
            fan_control::AttributeId::SpeedMax
                | fan_control::AttributeId::SpeedSetting
                | fan_control::AttributeId::SpeedCurrent
        ))
        .with_cmds(with!());

    const FAN_MODE_SEQUENCE: FanModeSequenceEnum = FanModeSequenceEnum::OffLowMedHighAuto;
    const SPEED_MAX: u8 = 3;

    // Implement delegated logic: the handler keeps FanMode, PercentSetting and
    // SpeedSetting consistent and persists them; the device only has to drive
    // the fan and say what it is doing
    fn set_fan(&self, setting: FanSetting) -> Result<(), DmError> {
        self.fan_controller.set(setting);
        Ok(())
    }

    fn current_speed(&self) -> CurrentSpeed {
        CurrentSpeed::Speed(self.fan_controller.speed())
    }

    // ...
}

fn main() {
    // Instantiate application cluster: the handler persists the settings under
    // the given KV key
    let fan_handler = FanControlHandler::new(
        Dataver::new_rand(rand),
        1,
        VENDOR_KEYS_START,
        FanDeviceLogic::new(),
    );

    // Build endpoint handler similar to pattern B.
}
```
## Pattern C: Coupled clusters

**When to use**: Clusters coupled with other clusters.

Certain Matter clusters define coupling behaviour with other clusters. These behaviours often require custom logic, different from cluster commands. Hence, cluster handlers of coupled clusters will need to be aware of each other.

### Implementation

Structurally, pattern C is very similar to pattern B with the following additions to the `<Cluster>Handler`
- Attributes for optionally containing references to coupled clusters. See `level_control_handler` in the UML diagram below.
- A public `init()` method that optionally takes references to the coupled handlers and validates the handler against the `<Cluster>Hooks::CLUSTER` configuration. For example, if LevelControl's OnOff feature is enabled, an OnOff cluster must be present

![Pattern C](assets/pattern_C.png)

_Fig 3: Representative UML diagram for Pattern C_

### Usage

1. `use rs_matter::dm::clusters::<cluster>::{<Cluster>Handler, <Cluster>Hooks};`
2. Implement `<Cluster>Hooks` for a `DeviceLogic` struct.
3. Instantiate the `<Cluster>Handler` struct with the `DeviceLogic` struct.
4. Call `init(&<coupled cluster>)` on `<Cluster>Handler`. This initialises the cluster on startup by wiring the coupled handlers and validating the handler setup with the configuration.
5. Chain the `<Cluster>Handler` to the endpoint handler.

```rust
// Implement device logic similar to pattern B.

fn main() {
	// Instantiate device logic handlers
	let on_off_logic = OnOffDeviceLogic::new();
	let level_control_logic = LevelControlDeviceLogic::new();

	// Instantiate cluster handlers
	let on_off_handler = OnOffHandler::new(on_off_logic);
	let level_control_handler = LevelControlHandler::new(level_control_logic);

	// Initialize cluster handlers, coupling clusters if required.
	on_off_handler.init(Some(&level_control_handler))?;
	level_control_handler.init(Some(&on_off_handler))?;

	// Build endpoint handler similar to pattern B.
}
```

## Pattern D: Derived clusters

**When to use**: A pseudo cluster with no cluster ID of its own, which several real cluster IDs are derived from.

The Matter spec defines *base* clusters that cannot be instantiated: they have no cluster ID and exist only to be derived from. Mode Base is the example — ten real clusters (RvcRunMode, DishwasherMode, OvenMode, …) each declare "I am a Mode Base", inherit its attributes and commands unchanged, and contribute only their own mode tags and status codes on top.

The IDL has no notion of this relationship, so codegen emits one full set of near-identical types per derived cluster: a `ClusterHandler` trait, `AttributeId` / `CommandId` enums, request and response types and a handler adaptor. Implementing the shared logic once per derived cluster would mean copying it ten times.

### Implementation

1. Implement the base cluster's logic once, as a `<Base>Handler` generic over a `<Base>Hooks` trait, exactly as in pattern B1. It must not name any derived cluster's generated types.
2. Where the shared logic does need to touch a generated type — writing a response struct, say — abstract over it with a small trait (see `ChangeToModeResponseWriter` in `mode.rs`), implemented per derived cluster by the macro below.
3. Write a macro that, per derived cluster, emits a submodule which:
   - re-exports the generated items for that cluster, so its cluster-specific enums (`ModeTag`, `StatusCode`) are reachable from one place,
   - defines a `CLUSTER` metadata constant and an `adapt()` function — the latter is needed because `<Base>Handler` implements one `ClusterHandler` trait per derived cluster and so cannot carry a single inherent `adapt`,
   - implements that cluster's `ClusterHandler` by forwarding into the shared handler,
   - `const`-asserts that the derived cluster still agrees with the base on any attribute ID the shared logic hardcodes.
4. Invoke the macro once per derived cluster. Give it a second form for the derived clusters that drop part of the base surface — MicrowaveOvenMode has no `ChangeToMode` command.

### Usage

Identical to pattern B1, except that the derived cluster is selected by `<Base>Hooks::CLUSTER` and the handler is adapted through the matching submodule:

```rust
use rs_matter::dm::clusters::mode::{
    rvc_run_mode, Mode, ModeChangeError, ModeHandler, ModeHooks, ModeId, ModeTag,
};
use rs_matter::dm::clusters::mode::rvc_run_mode::ModeTag as RunTag;

const MODES: &[Mode<RunTag>] = &[
    Mode::new(0, "Idle", &[ModeTag::Standard(RunTag::Idle)]),
    Mode::new(1, "Cleaning", &[ModeTag::Standard(RunTag::Cleaning)]),
];

impl ModeHooks for RvcDeviceLogic {
    // Selects *which* derived cluster this handler serves
    const CLUSTER: Cluster<'static> = rvc_run_mode::CLUSTER;
    type ModeTag = RunTag;

    fn supported_modes(&self) -> &[Mode<'_, RunTag>] { MODES }
    fn current_mode(&self) -> ModeId { self.mode.get() }

    fn change_to_mode(&self, mode: ModeId) -> Result<(), ModeChangeError> {
        if self.dust_bin_missing() {
            return Err(ModeChangeError::derived(
                rvc_run_mode::StatusCode::DustBinMissing as _,
                "The dust bin is missing",
            ));
        }

        self.start_cleaning(mode);
        self.mode.set(mode); // CurrentMode is non-volatile
        Ok(())
    }
}

fn main() {
    let handler = ModeHandler::new(Dataver::new_rand(rand), RvcDeviceLogic::new());

    let device_handler = EmptyHandler.chain(
        |e, c| e == 1 && c == rvc_run_mode::CLUSTER.id,
        rvc_run_mode::adapt(handler),
    );
}
```


# Cluster Support

The following table summarises the implementation pattern types used for Matter v1.3 clusters.
Pattern D applies only to clusters derived from a base (ID-less) cluster.
Provisional clusters are not included.

All clusters are supported by pattern A.
✅ indicates that a pattern is required and implemented.
⚫ indicates that a pattern is not required.
❌ indicates that a pattern is required and not yet implemented.
Blank entries indicate that an assessment has not yet been made to identify if the pattern is required.

**Note** Some clusters support multiple patterns, excluding pattern A. Consult the cluster specific documentation for further explanation on how to use them.

**Note** Events are currently not supported. See issue [#36](https://github.com/project-chip/rs-matter/issues/36).


| Cluster                                               | A  | B  | B1 | C  | D  | notes |
| ----------------------------------------------------- | -- | -- | -- | -- | -- | ----- |
| **System Clusters** Matter Specification v1.3.0.1     |    |    |    |    |    |       |
|                                                       |    |    |    |    |    |       |
| **9. System Model Specification**                     |    |    |    |    |    |       |
| Descriptor                                            | ✅ | ✅ | ✅ | ⚫ |    |       |
| Binding                                               | ✅ | ✅ | ✅ | ⚫ |    |       |
| FixedLabel                                            | ✅ | ✅ | ⚫ | ⚫ |    |       |
| UserLabel                                             | ✅ | ✅ | ⚫ | ⚫ |    |       |
| AccessControl                                         | ✅ | ✅ | ⚫ | ⚫ |    |       |
| BridgedDeviceBasicInformation                         | ✅ | ✅ | ⚫ | ⚫ |    |       |
| Actions                                               | ✅ |    |    |    |    |       |
| ProxyDiscovery                                        | ✅ |    |    |    |    |       |
| ProxyConfiguration                                    | ✅ |    |    |    |    |       |
| ProxyValid                                            | ✅ |    |    |    |    |       |
| IcdManagement                                         | ✅ | ✅ | ⚫ | ⚫ |    |       |
|                                                       |    |    |    |    |    |       |
| **11. Service and Device Management**                 |    |    |    |    |    |       |
| BasicInformation                                      | ✅ | ✅ | ⚫ | ⚫ |    |       |
| GroupKeyManagement                                    | ✅ | ✅ | ⚫ | ⚫ |    |       |
| Groups                                                | ✅ | ✅ | ⚫ | ⚫ |    |       |
| Identify                                              | ✅ | ⚫ | ✅ | ⚫ |    |       |
| LocalizationConfiguration                             | ✅ | ✅ |    |    |    |       |
| TimeFormatLocalization                                | ✅ |    |    |    |    |       |
| UnitLocalization                                      | ✅ |    |    |    |    |       |
| PowerSourceConfiguration (deprecated)                 | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| PowerSource                                           | ✅ | ⚫ | ✅ | ⚫ |    |       |
| NetworkCommissioning                                  | ✅ | ⚫ | ✅ | ⚫ |    |       |
| GeneralCommissioning                                  | ✅ | ⚫ | ✅ | ⚫ |    |       |
| DiagnosticLogs                                        | ✅ | ⚫ | ✅ | ⚫ |    |       |
| GeneralDiagnostics                                    | ✅ | ⚫ | ✅ | ⚫ |    |       |
| SoftwareDiagnostics                                   | ✅ | ⚫ | ✅ | ⚫ |    |       |
| ThreadNetworkDiagnostics                              | ✅ | ⚫ | ✅ | ⚫ |    |       |
| WiFiNetworkDiagnostics                                | ✅ | ⚫ | ✅ | ⚫ |    |       |
| EthernetNetworkDiagnostics                            | ✅ | ⚫ | ✅ | ⚫ |    |       |
| TimeSynchronization                                   | ✅ | ✅*| ⚫*| ⚫ |    |       |
| OperationalCredentials                                | ✅ | ✅ | ⚫ | ⚫ |    |       |
| AdministratorCommissioning                            | ✅ | ✅ | ⚫ | ⚫ |    |       |
| OtaSoftwareUpdateProvider                             | ✅ | ⚫ | ✅ | ⚫ |    |       |
| OtaSoftwareUpdateRequestor                            | ✅ | ✅ | ⚫ | ⚫ |    |       |
|                                                       |    |    |    |    |    |       |
| **Application Clusters** (incomplete list) | | |  |    |    |       |
|                                                       |    |    |    |    |    |       |
| **1. General**                                        |    |    |    |    |    |       |
| Switch                                                | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| OnOff                                                 | ✅ | ⚫ | ✅ | ✅ | ⚫ |       |
| LevelControl                                          | ✅ | ⚫ | ✅ | ✅ | ⚫ |       |
| BooleanState                                          | ✅ |    |    |    |    |       |
| ModeSelect                                            | ✅ | ⚫ | ✅ | ❌ | ⚫ | `OnMode` / OnOff coupling is driven by the application, see `apply_on_mode` |
|                                                       |    |    |    |    |    |       |
| **Mode Base derived clusters**                        |    |    |    |    |    | all served by one `ModeHandler`, see pattern D |
| OvenMode                                              | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| LaundryWasherMode                                     | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| RefrigeratorAndTemperatureControlledCabinetMode       | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| RvcRunMode                                            | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| RvcCleanMode                                          | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| DishwasherMode                                        | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| MicrowaveOvenMode                                     | ✅ | ⚫ | ✅ | ⚫ | ✅ | no `ChangeToMode`; driven by MicrowaveOvenControl |
| EnergyEvseMode                                        | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| WaterHeaterMode                                       | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| DeviceEnergyManagementMode                            | ✅ | ⚫ | ✅ | ⚫ | ✅ |       |
| LowPower                                              | ✅ |    |    |    |    |       |
| WakeOnLan                                             | ✅ |    |    |    |    |       |
| OperationalState                                      | ✅ |    |    |    |    |       |
|                                                       |    |    |    |    |    |       |
| **2. Measurement and Sensing**                        |    |    |    |    |    |       |
| IlluminanceMeasurement                                | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| TemperatureMeasurement                                | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| PressureMeasurement                                   | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| FlowMeasurement                                       | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| RelativeHumidityMeasurement                           | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| OccupancySensing                                      | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| HepaFilterMonitoring                                  | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| ActivatedCarbonFilterMonitoring                       | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| AirQuality                                            | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| CarbonMonoxideConcentrationMeasurement                | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| CarbonDioxideConcentrationMeasurement                 | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| NitrogenDioxideConcentrationMeasurement               | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| OzoneConcentrationMeasurement                         | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| Pm25ConcentrationMeasurement                          | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| FormaldehydeConcentrationMeasurement                  | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| Pm1ConcentrationMeasurement                           | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| Pm10ConcentrationMeasurement                          | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| TotalVolatileOrganicCompoundsConcentrationMeasurement | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| RadonConcentrationMeasurement                         | ✅ | ⚫ | ⚫ | ⚫ |    |       |
| SmokeCoAlarm                                          | ✅ |    |    |    |    |       |
| ElectricalEnergyMeasurement                           | ✅ | ⚫ | ✅ | ⚫ |    | import-only (`IMPE` with `CUME` and/or `PERE`); no export (`EXPE`) |
| ElectricalPowerMeasurement                            | ✅ | ⚫ | ✅ | ⚫ |    | `DC` or single-phase `AC`; no `Ranges`, `POLY`, `HARM` or `PWRQ` |
|                                                       |    |    |    |    |    |       |
| **Power Topology** Matter Core Specification          |    |    |    |    |    | defined by the Core spec, not the Application Cluster spec; listed here beside the two measurement clusters it describes |
| PowerTopology                                         | ✅ | ✅ | ⚫ | ⚫ |    | `NODE` topology only; `TREE` / `SET` (and `DYPF`) need endpoint enumeration |
|                                                       |    |    |    |    |    |       |
| **3. Lighting**                                       |    |    |    |    |    |       |
| ColorControl                                          | ✅ |    |    |    |    |       |
|                                                       |    |    |    |    |    |       |
| **4. HVAC**                                           |    |    |    |    |    |       |
| PumpConfigurationAndControl                           | ✅ |    |    |    |    |       |
| Thermostat                                            | ✅ | ⚫ | ✅ | ⚫ |    | `HEAT`, `COOL` and `AUTO`, plus the optional `SetpointChangeSource`/`Amount`/`Timestamp`; events are served only if the consumer opts into `TEVT`, which is provisional; occupancy, schedules, presets and suggestions are not implemented |
| FanControl                                            | ✅ | ⚫ | ✅ | ⚫ |    | all six features; `PercentSetting` is the source of truth, `FanMode` / `SpeedSetting` are derived per the spec's percent and speed rules; no Scenes integration |
| ThermostatUserInterfaceConfiguration                  | ✅ |    |    |    |    |       |
|                                                       |    |    |    |    |    |       |
| **5. Closures**                                       |    |    |    |    |    |       |
| DoorLock                                              | ✅ |    |    |    |    |       |
| WindowCovering                                        | ✅ |    |    |    |    |       |
|                                                       |    |    |    |    |    |       |
| **6. Media**                                          |    |    |    |    |    |       |
| AccountLogin                                          | ✅ |    |    |    |    |       |
| ApplicationBasic                                      | ✅ |    |    |    |    |       |
| ApplicationLauncher                                   | ✅ |    |    |    |    |       |
| AudioOutput                                           | ✅ |    |    |    |    |       |
| Channel                                               | ✅ |    |    |    |    |       |
| ContentLauncher                                       | ✅ |    |    |    |    |       |
| KeypadInput                                           | ✅ |    |    |    |    |       |
| MediaInput                                            | ✅ |    |    |    |    |       |
| MediaPlayback                                         | ✅ |    |    |    |    |       |
| TargetNavigator                                       | ✅ |    |    |    |    |       |
|                                                       |    |    |    |    |    |       |
| **7. Robots**                                         |    |    |    |    |    | RvcRunMode / RvcCleanMode are listed under Mode Base derived clusters |
| RvcOperationalState                                   | ✅ |    |    |    |    |       |
|                                                       |    |    |    |    |    |       |
| **8. Home Appliances**                                |    |    |    |    |    | the appliance `*Mode` clusters are listed under Mode Base derived clusters |
| TemperatureControl                                    | ✅ |    |    |    |    |       |
| DishwasherAlarm                                       | ✅ |    |    |    |    |       |
| LaundryWasherControls                                 | ✅ |    |    |    |    |       |
| RefrigeratorAlarm                                     | ✅ |    |    |    |    |       |
