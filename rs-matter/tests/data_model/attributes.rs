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

use rs_matter::dm::clusters::app::on_off::{
    self, test::TestOnOffDeviceLogic, ClusterHandler as _, NoLevelControl,
};
use rs_matter::dm::clusters::basic_info::{self, BasicInfoConfig};
use rs_matter::dm::devices::test::TEST_DEV_DET;
use rs_matter::dm::GlobalElements;
use rs_matter::im::GenericPath;
use rs_matter::im::{AttrPath, AttrStatus};
use rs_matter::im::{ImStatusCode, ImStatusErrorCode};

use crate::common::e2e::im::attributes::read_reqs;
use crate::common::e2e::im::{
    attributes::TestAttrData, echo_cluster, ReplyProcessor, TestReadReq, TestReportDataMsg,
};
use crate::common::e2e::tlv::TLVTest;
use crate::common::e2e::{new_default_runner, new_default_runner_with_dev_det};
use crate::common::init_env_logger;
use crate::{attr_data, attr_data_path, attr_read_status_resp};

#[test]
fn test_read_success() {
    // 3 Attr Read Requests
    // - first on endpoint 0, att1
    // - second on endpoint 1, att2
    // - third on endpoint 1, attcustom a custom attribute
    init_env_logger();

    let ep0_att1 = GenericPath::new(
        Some(0),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::Att1 as u32),
    );
    let ep1_att2 = GenericPath::new(
        Some(1),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::Att2 as u32),
    );
    let ep1_attcustom = GenericPath::new(
        Some(1),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::AttCustom as u32),
    );
    let input = &[
        AttrPath::from_gp(&ep0_att1),
        AttrPath::from_gp(&ep1_att2),
        AttrPath::from_gp(&ep1_attcustom),
    ];
    let expected = &[
        attr_data_path!(ep0_att1, Some(&0x1234u16)),
        attr_data_path!(ep1_att2, Some(&0x5678u16)),
        attr_data_path!(ep1_attcustom, Some(&echo_cluster::ATTR_CUSTOM_VALUE)),
    ];
    read_reqs(input, expected);
}

#[test]
fn test_read_unsupported_fields() {
    // 5 reads
    // - endpoint doesn't exist - UnsupportedEndpoint
    // - cluster doesn't exist - UnsupportedCluster
    // - cluster doesn't exist and endpoint is wildcard - Silently ignore
    // - attribute doesn't exist - UnsupportedAttribute
    // - attribute doesn't exist and endpoint is wildcard - Silently ignore
    //
    // Note: a path with a wildcard cluster and a concrete non-global
    // attribute id is rejected at the request level with InvalidAction
    // (per Matter spec section 8.9.2.3) and is therefore covered by a
    // dedicated integration test rather than this per-path test.
    init_env_logger();

    let invalid_endpoint = GenericPath::new(
        Some(2),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::Att1 as u32),
    );
    let invalid_cluster = GenericPath::new(
        Some(0),
        Some(0x1234),
        Some(echo_cluster::AttributesDiscriminants::Att1 as u32),
    );
    let invalid_cluster_wc_endpoint = GenericPath::new(
        None,
        Some(0x1234),
        Some(echo_cluster::AttributesDiscriminants::AttCustom as u32),
    );
    let invalid_attribute = GenericPath::new(Some(0), Some(echo_cluster::ID), Some(0x1234));
    let invalid_attribute_wc_endpoint =
        GenericPath::new(None, Some(echo_cluster::ID), Some(0x1234));
    let input = &[
        AttrPath::from_gp(&invalid_endpoint),
        AttrPath::from_gp(&invalid_cluster),
        AttrPath::from_gp(&invalid_cluster_wc_endpoint),
        AttrPath::from_gp(&invalid_attribute),
        AttrPath::from_gp(&invalid_attribute_wc_endpoint),
    ];

    let expected = &[
        attr_read_status_resp!(
            &invalid_endpoint,
            ImStatusErrorCode::UnsupportedEndpoint.into()
        ),
        attr_read_status_resp!(
            &invalid_cluster,
            ImStatusErrorCode::UnsupportedCluster.into()
        ),
        attr_read_status_resp!(
            &invalid_attribute,
            ImStatusErrorCode::UnsupportedAttribute.into()
        ),
    ];
    read_reqs(input, expected);
}

#[test]
fn test_read_wc_endpoint_all_have_clusters() {
    // 1 Attr Read Requests
    // - wildcard endpoint, att1
    // - 2 responses are expected
    init_env_logger();

    let wc_ep_att1 = GenericPath::new(
        None,
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::Att1 as u32),
    );
    let input = &[AttrPath::from_gp(&wc_ep_att1)];

    let expected = &[
        attr_data!(
            0,
            echo_cluster::ID,
            echo_cluster::AttributesDiscriminants::Att1,
            Some(&0x1234u16)
        ),
        attr_data!(
            1,
            echo_cluster::ID,
            echo_cluster::AttributesDiscriminants::Att1,
            Some(&0x1234u16)
        ),
    ];
    read_reqs(input, expected);
}

#[test]
fn test_read_wc_endpoint_only_1_has_cluster() {
    // 1 Attr Read Requests
    // - wildcard endpoint, on/off Cluster OnOff Attribute
    // - 1 response are expected
    init_env_logger();

    let wc_ep_onoff = GenericPath::new(
        None,
        Some(on_off::OnOffHandler::<'_, TestOnOffDeviceLogic, NoLevelControl>::CLUSTER.id),
        Some(on_off::AttributeId::OnOff as u32),
    );
    let input = &[AttrPath::from_gp(&wc_ep_onoff)];

    let expected = &[attr_data!(
        1,
        on_off::OnOffHandler::<'_, TestOnOffDeviceLogic, NoLevelControl>::CLUSTER.id,
        on_off::AttributeId::OnOff,
        Some(&false)
    )];
    read_reqs(input, expected);
}

#[test]
fn test_read_wc_endpoint_wc_attribute() {
    // 1 Attr Read Request
    // - wildcard endpoint, wildcard attribute
    // - 8 responses are expected, 1+3 attributes on endpoint 0, 1+3 on endpoint 1
    init_env_logger();
    let wc_ep_wc_attr = GenericPath::new(None, Some(echo_cluster::ID), None);
    let input = &[AttrPath::from_gp(&wc_ep_wc_attr)];

    let attr_list: &[u32] = &[
        echo_cluster::AttributesDiscriminants::Att1 as _,
        echo_cluster::AttributesDiscriminants::Att2 as _,
        echo_cluster::AttributesDiscriminants::AttWrite as _,
        echo_cluster::AttributesDiscriminants::AttCustom as _,
        echo_cluster::AttributesDiscriminants::AttWriteList as _,
        GlobalElements::GeneratedCmdList as _,
        GlobalElements::AcceptedCmdList as _,
        GlobalElements::EventList as _,
        GlobalElements::AttributeList as _,
        GlobalElements::FeatureMap as _,
        GlobalElements::ClusterRevision as _,
    ];

    let gen_cmd_list: &[u32] = &[echo_cluster::RespCommands::EchoResp as _];

    let acc_cmd_list: &[u32] = &[echo_cluster::Commands::EchoReq as _];

    let event_list: &[u32] = &[
        echo_cluster::Events::Event1 as _,
        echo_cluster::Events::Event2 as _,
    ];

    let expected = &[
        attr_data!(
            0,
            echo_cluster::ID,
            echo_cluster::AttributesDiscriminants::Att1,
            Some(&0x1234u16)
        ),
        attr_data!(
            0,
            echo_cluster::ID,
            echo_cluster::AttributesDiscriminants::Att2,
            Some(&0x5678u16)
        ),
        attr_data!(
            0,
            echo_cluster::ID,
            echo_cluster::AttributesDiscriminants::AttCustom,
            Some(&echo_cluster::ATTR_CUSTOM_VALUE)
        ),
        attr_data!(
            0,
            echo_cluster::ID,
            GlobalElements::GeneratedCmdList,
            Some(&gen_cmd_list)
        ),
        attr_data!(
            0,
            echo_cluster::ID,
            GlobalElements::AcceptedCmdList,
            Some(&acc_cmd_list)
        ),
        attr_data!(
            0,
            echo_cluster::ID,
            GlobalElements::EventList,
            Some(&event_list)
        ),
        attr_data!(
            0,
            echo_cluster::ID,
            GlobalElements::AttributeList,
            Some(&attr_list)
        ),
        attr_data!(0, echo_cluster::ID, GlobalElements::FeatureMap, Some(&0u8)),
        attr_data!(
            0,
            echo_cluster::ID,
            GlobalElements::ClusterRevision,
            Some(&1u8)
        ),
        attr_data!(
            1,
            echo_cluster::ID,
            echo_cluster::AttributesDiscriminants::Att1,
            Some(&0x1234u16)
        ),
        attr_data!(
            1,
            echo_cluster::ID,
            echo_cluster::AttributesDiscriminants::Att2,
            Some(&0x5678u16)
        ),
        attr_data!(
            1,
            echo_cluster::ID,
            echo_cluster::AttributesDiscriminants::AttCustom,
            Some(&echo_cluster::ATTR_CUSTOM_VALUE)
        ),
        attr_data!(
            1,
            echo_cluster::ID,
            GlobalElements::GeneratedCmdList,
            Some(&gen_cmd_list)
        ),
        attr_data!(
            1,
            echo_cluster::ID,
            GlobalElements::AcceptedCmdList,
            Some(&acc_cmd_list)
        ),
        attr_data!(
            1,
            echo_cluster::ID,
            GlobalElements::EventList,
            Some(&event_list)
        ),
        attr_data!(
            1,
            echo_cluster::ID,
            GlobalElements::AttributeList,
            Some(&attr_list)
        ),
        attr_data!(1, echo_cluster::ID, GlobalElements::FeatureMap, Some(&0u8)),
        attr_data!(
            1,
            echo_cluster::ID,
            GlobalElements::ClusterRevision,
            Some(&1u8)
        ),
    ];
    read_reqs(input, expected);
}

#[test]
fn test_write_success() {
    // 2 Attr Write Request
    // - first on endpoint 0, AttWrite
    // - second on endpoint 1, AttWrite
    let val0 = 10;
    let val1 = 15;
    init_env_logger();

    let ep0_att = GenericPath::new(
        Some(0),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );
    let ep1_att = GenericPath::new(
        Some(1),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );

    let input = &[
        TestAttrData::new(None, AttrPath::from_gp(&ep0_att), &val0 as _),
        TestAttrData::new(None, AttrPath::from_gp(&ep1_att), &val1 as _),
    ];
    let expected = &[
        AttrStatus::from_gp(&ep0_att, ImStatusCode::Success, None),
        AttrStatus::from_gp(&ep1_att, ImStatusCode::Success, None),
    ];

    let im = new_default_runner();
    let handler = im.handler();

    im.add_default_acl();
    im.handle_write_reqs(&handler, input, expected);

    assert_eq!(val0, handler.echo_cluster(0).att_write.get());
    assert_eq!(val1, handler.echo_cluster(1).att_write.get());
}

#[test]
fn test_write_wc_endpoint() {
    // 1 Attr Write Request
    // - wildcard endpoint, AttWrite
    let val0 = 10;
    init_env_logger();

    let ep_att = GenericPath::new(
        None,
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );
    let input = &[TestAttrData::new(
        None,
        AttrPath::from_gp(&ep_att),
        &val0 as _,
    )];

    let ep0_att = GenericPath::new(
        Some(0),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );

    let ep1_att = GenericPath::new(
        Some(1),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );
    let expected = &[
        AttrStatus::from_gp(&ep0_att, ImStatusCode::Success, None),
        AttrStatus::from_gp(&ep1_att, ImStatusCode::Success, None),
    ];

    let im = new_default_runner();
    let handler = im.handler();

    im.add_default_acl();
    im.handle_write_reqs(&handler, input, expected);

    assert_eq!(val0, handler.echo_cluster(0).att_write.get());
}

#[test]
fn test_write_unsupported_fields() {
    // 7 writes
    // - endpoint doesn't exist - UnsupportedEndpoint
    // - cluster doesn't exist - UnsupportedCluster
    // - attribute doesn't exist - UnsupportedAttribute
    // - cluster doesn't exist and endpoint is wildcard - Silently ignore
    // - attribute doesn't exist and endpoint is wildcard - Silently ignore
    // - cluster is wildcard - Cluster cannot be wildcard - UnsupportedCluster
    // - attribute is wildcard - Attribute cannot be wildcard - UnsupportedAttribute
    init_env_logger();

    let val0 = 50;

    let invalid_endpoint = GenericPath::new(
        Some(4),
        Some(echo_cluster::ID),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );
    let invalid_cluster = GenericPath::new(
        Some(0),
        Some(0x1234),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );
    let invalid_attribute = GenericPath::new(Some(0), Some(echo_cluster::ID), Some(0x1234));
    let wc_endpoint_invalid_cluster = GenericPath::new(
        None,
        Some(0x1234),
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );
    let wc_endpoint_invalid_attribute =
        GenericPath::new(None, Some(echo_cluster::ID), Some(0x1234));
    let wc_cluster = GenericPath::new(
        Some(0),
        None,
        Some(echo_cluster::AttributesDiscriminants::AttWrite as u32),
    );
    let wc_attribute = GenericPath::new(Some(0), Some(echo_cluster::ID), None);

    let input = &[
        TestAttrData::new(None, AttrPath::from_gp(&invalid_endpoint), &val0 as _),
        TestAttrData::new(None, AttrPath::from_gp(&invalid_cluster), &val0 as _),
        TestAttrData::new(None, AttrPath::from_gp(&invalid_attribute), &val0 as _),
        TestAttrData::new(
            None,
            AttrPath::from_gp(&wc_endpoint_invalid_cluster),
            &val0 as _,
        ),
        TestAttrData::new(
            None,
            AttrPath::from_gp(&wc_endpoint_invalid_attribute),
            &val0 as _,
        ),
        TestAttrData::new(None, AttrPath::from_gp(&wc_cluster), &val0 as _),
        TestAttrData::new(None, AttrPath::from_gp(&wc_attribute), &val0 as _),
    ];
    let expected = &[
        AttrStatus::from_gp(
            &invalid_endpoint,
            ImStatusErrorCode::UnsupportedEndpoint.into(),
            None,
        ),
        AttrStatus::from_gp(
            &invalid_cluster,
            ImStatusErrorCode::UnsupportedCluster.into(),
            None,
        ),
        AttrStatus::from_gp(
            &invalid_attribute,
            ImStatusErrorCode::UnsupportedAttribute.into(),
            None,
        ),
        AttrStatus::from_gp(
            &wc_cluster,
            ImStatusErrorCode::UnsupportedCluster.into(),
            None,
        ),
        AttrStatus::from_gp(
            &wc_attribute,
            ImStatusErrorCode::UnsupportedAttribute.into(),
            None,
        ),
    ];
    let im = new_default_runner();
    let handler = im.handler();

    im.add_default_acl();
    im.handle_write_reqs(&handler, input, expected);

    assert_eq!(
        echo_cluster::ATTR_WRITE_DEFAULT_VALUE,
        handler.echo_cluster(0).att_write.get()
    );
}

#[test]
fn test_unique_id_is_kept_until_a_factory_reset() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();

    let path = unique_id_path();
    let input = &[AttrPath::from_gp(&path)];
    let unique_id = || {
        im.matter
            .with_state(|state| state.basic_info_settings.unique_id)
    };
    // A read whose value is not known in advance: only the path is compared.
    let read_any = || {
        im.test_one(
            im.handler(),
            TLVTest::read(
                TestReadReq::reqs(input),
                TestReportDataMsg::reports(&[attr_data_path!(path, None)]),
                ReplyProcessor::remove_attr_data,
            ),
        )
    };

    // The first read mints the value, and later reads serve the same one, as
    // 16 upper-case hex digits.
    assert_eq!(unique_id(), None);
    read_any();
    let minted = unique_id().unwrap();
    let text = format!("{minted:016X}");
    im.handle_read_reqs(
        im.handler(),
        input,
        &[attr_data_path!(path, Some(&text.as_str()))],
    );

    // A factory reset clears it, so the next read mints a new one.
    im.matter
        .with_state(|state| state.basic_info_settings.reset());
    read_any();
    assert_ne!(unique_id(), Some(minted));
    assert!(unique_id().is_some());
}

#[test]
fn test_unique_id_from_the_config_is_served_as_is() {
    init_env_logger();

    const DEV_DET: BasicInfoConfig<'static> = BasicInfoConfig {
        unique_id: "fixed-unique-id",
        ..TEST_DEV_DET
    };

    let im = new_default_runner_with_dev_det(&DEV_DET);
    im.add_default_acl();

    let path = unique_id_path();
    im.handle_read_reqs(
        im.handler(),
        &[AttrPath::from_gp(&path)],
        &[attr_data_path!(path, Some(&"fixed-unique-id"))],
    );

    // Nothing is minted or persisted.
    assert_eq!(
        im.matter
            .with_state(|state| state.basic_info_settings.unique_id),
        None
    );
}

fn unique_id_path() -> GenericPath {
    GenericPath::new(
        Some(0),
        Some(basic_info::FULL_CLUSTER.id),
        Some(basic_info::AttributeId::UniqueID as u32),
    )
}
