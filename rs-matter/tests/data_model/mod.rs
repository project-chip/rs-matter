/*
 *
 *    Copyright (c) 2022-2027 Project CHIP Authors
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

mod acl_and_dataver;
mod attribute_lists;
mod attributes;
mod aux_acl;
mod commands;
mod commissioning_window;
mod events;
mod fan_control;
mod gen_diag;
#[cfg(feature = "groups")]
mod groupcast;
#[cfg(feature = "groups")]
mod groups;
mod grp_key_mgmt;
mod long_reads;
mod provisional;
mod push_av_stream;
mod subscribe;
mod thermostat;
mod timed_requests;
mod webrtc_prov;
