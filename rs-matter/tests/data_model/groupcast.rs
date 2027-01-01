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

//! Tests for the privileges which the commands of the Groupcast cluster need: `Manage`,
//! and `Administer` for the fields that change keys or the auxiliary ACL.

use core::num::NonZeroU8;

use rs_matter::acl::{AclEntry, AuthMode};
use rs_matter::crypto::Crypto;
use rs_matter::dm::clusters::groupcast::{self, CommandId, Feature, GroupcastHandler};
use rs_matter::dm::devices::DEV_TYPE_ROOT_NODE;
use rs_matter::dm::{
    Async, ChainedHandler, Cluster, Dataver, EmptyHandler, Endpoint, Node, Privilege,
};
use rs_matter::im::{CmdPath, CmdStatus, ImStatusCode, ImStatusErrorCode};
use rs_matter::tlv::{Octets, ToTLV};

use crate::common::e2e::im::commands::{TestCmdData, TestCmdResp};
use crate::common::e2e::{new_default_runner, E2eRunner};
use crate::common::init_env_logger;

const FEATURES: Feature = Feature::LISTENER.union(Feature::SENDER);

const CLUSTERS: &[Cluster<'static>] = &[groupcast::cluster(FEATURES)];

const NODE: Node<'static> = Node {
    endpoints: &[Endpoint::new(0, &[DEV_TYPE_ROOT_NODE], CLUSTERS)],
};

const KEY: &[u8] = &[0xd0; 16];

/// TLV mirror of `JoinGroupRequest`, up to its `UseAuxiliaryACL` field.
#[derive(Debug, Clone, PartialEq, ToTLV)]
struct TestJoinGroupReq<'a> {
    group_id: u16,
    endpoints: &'a [u16],
    key_set_id: u16,
    key: Option<Octets<'a>>,
    use_auxiliary_acl: Option<bool>,
}

/// TLV mirror of `UpdateGroupKeyRequest`.
#[derive(Debug, Clone, PartialEq, ToTLV)]
struct TestUpdateGroupKeyReq<'a> {
    group_id: u16,
    key_set_id: u16,
    key: Option<Octets<'a>>,
}

/// Leave the peer with just the given privilege.
fn set_privilege<C: Crypto>(im: &E2eRunner<C>, privilege: Privilege) {
    let mut entry = AclEntry::new(None, privilege, AuthMode::Case);
    entry.add_subject(E2eRunner::<C>::PEER_ID).unwrap();

    im.matter.with_state(|state| {
        let fabric = state
            .fabrics
            .fabric_mut(NonZeroU8::new(1).unwrap())
            .unwrap();

        fabric.acl_remove_all();
        fabric.acl_add(entry).unwrap();
    });
}

#[test]
fn test_key_needs_administer() {
    init_env_logger();

    let im = new_default_runner();

    let dm = (
        NODE,
        ChainedHandler::new(
            |e, c| e == 0 && c == CLUSTERS[0].id,
            Async(GroupcastHandler::new(Dataver::new(1), &im.matter, FEATURES).adapt()),
            EmptyHandler,
        ),
    );

    let path = |cmd: CommandId| CmdPath::new(Some(0), Some(CLUSTERS[0].id), Some(cmd as u32));
    let status = |cmd, status| TestCmdResp::Status(CmdStatus::new(path(cmd), status, None, None));

    // Join as a sender, which needs no endpoints
    let join = |group_id, key_set_id, key: Option<&[u8]>, use_auxiliary_acl, expected| {
        let req = TestJoinGroupReq {
            group_id,
            endpoints: &[],
            key_set_id,
            key: key.map(Octets),
            use_auxiliary_acl,
        };

        im.handle_commands(
            &dm,
            &[TestCmdData::new(path(CommandId::JoinGroup), &req)],
            &[status(CommandId::JoinGroup, expected)],
        );
    };
    let update = |group_id, key_set_id, key: Option<&[u8]>, expected| {
        let req = TestUpdateGroupKeyReq {
            group_id,
            key_set_id,
            key: key.map(Octets),
        };

        im.handle_commands(
            &dm,
            &[TestCmdData::new(path(CommandId::UpdateGroupKey), &req)],
            &[status(CommandId::UpdateGroupKey, expected)],
        );
    };

    let denied = || ImStatusErrorCode::UnsupportedAccess.into();
    let not_found = || ImStatusErrorCode::NotFound.into();

    set_privilege(&im, Privilege::MANAGE);

    join(1, 1, Some(KEY), None, denied());
    // The refused command left neither the key set nor the group
    join(1, 1, None, None, not_found());
    update(1, 1, None, not_found());
    // An unknown group is reported as such
    update(1, 1, Some(KEY), not_found());

    set_privilege(&im, Privilege::ADMIN);

    join(1, 1, Some(KEY), None, ImStatusCode::Success);

    set_privilege(&im, Privilege::MANAGE);

    // `Manage` is enough with an existing key set
    join(2, 1, None, None, ImStatusCode::Success);
    update(1, 1, None, ImStatusCode::Success);

    join(2, 1, None, Some(true), denied());
    update(1, 2, Some(KEY), denied());
    // The refused command did not add the key set
    update(1, 2, None, not_found());

    set_privilege(&im, Privilege::ADMIN);

    update(1, 2, Some(KEY), ImStatusCode::Success);
}
