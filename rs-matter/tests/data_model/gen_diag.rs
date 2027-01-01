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

use rs_matter::dm::clusters::gen_diag::{GenDiag, HardwareFaultEnum, HardwareFaults};
use rs_matter::dm::DmError;
use rs_matter::im::{AttrPath, GenericPath, ImStatusErrorCode};

use crate::attr_data;
use crate::common::e2e::new_default_runner;
use crate::common::init_env_logger;

/// A `GenDiag` source with two active hardware faults.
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

static FAULTY_DIAG: FaultyDiag = FaultyDiag;

/// Reading `ActiveHardwareFaults` through `GenDiagHandler` returns the
/// faults reported by the `GenDiag` hook, in discriminant order.
#[test]
fn active_hardware_faults_reads_non_empty_list() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();
    let handler = im.handler_with_gen_diag(&FAULTY_DIAG);

    let path = GenericPath::new(Some(0), Some(51), Some(5));
    let input = &[AttrPath::from_gp(&path)];
    let faults = [HardwareFaultEnum::Sensor, HardwareFaultEnum::PowerSource];
    let expected = &[attr_data!(
        0,
        51,
        rs_matter::dm::clusters::gen_diag::AttributeId::ActiveHardwareFaults,
        Some(&faults)
    )];

    im.handle_read_reqs(&handler, input, expected);
}
