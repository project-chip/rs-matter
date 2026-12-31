/*
 * Copyright (c) 2025-2026 Project CHIP Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! A module for generating the cluster metadata for a given IDL cluster.
//!
//! In other words, the `Cluster<'static>` static instance as well as simple enums for
//! the IDs of the cluster attributes, commands and command responses.

use proc_macro2::{Literal, TokenStream};
use quote::quote;

use std::collections::HashSet;

use super::id::{ident, idl_attribute_name_to_enum_variant_name};
use super::parser::{AccessPrivilege, Cluster, Entities, EntityContext, StructType};
use super::IdlGenerateContext;

/// The `(cluster, attribute)` IDs of the attributes with the Changes Omitted quality.
///
/// The IDL does not carry this quality, so they are taken from the `changeOmitted`
/// attributes in `data_model/1.6.1` of the CHIP SDK.
const CHANGES_OMITTED_ATTRIBUTES: &[(u64, u64)] = &[
    // Access Control
    (0x001F, 0x0007), // AuxiliaryACL
    // Power Source
    (0x002F, 0x0003), // WiredAssessedInputVoltage
    (0x002F, 0x0004), // WiredAssessedInputFrequency
    (0x002F, 0x0006), // WiredAssessedCurrent
    (0x002F, 0x000B), // BatVoltage
    (0x002F, 0x001D), // BatChargingCurrent
    // General Diagnostics
    (0x0033, 0x0002), // UpTime
    (0x0033, 0x0003), // TotalOperationalHours
    (0x0033, 0x000A), // DeviceLoadStatus
    // Software Diagnostics
    (0x0034, 0x0000), // ThreadMetrics
    (0x0034, 0x0001), // CurrentHeapFree
    (0x0034, 0x0002), // CurrentHeapUsed
    (0x0034, 0x0003), // CurrentHeapHighWatermark
    // Thread Network Diagnostics
    (0x0035, 0x0006), // OverrunCount
    (0x0035, 0x000E), // DetachedRoleCount
    (0x0035, 0x000F), // ChildRoleCount
    (0x0035, 0x0010), // RouterRoleCount
    (0x0035, 0x0011), // LeaderRoleCount
    (0x0035, 0x0012), // AttachAttemptCount
    (0x0035, 0x0013), // PartitionIdChangeCount
    (0x0035, 0x0014), // BetterPartitionAttachAttemptCount
    (0x0035, 0x0015), // ParentChangeCount
    (0x0035, 0x0016), // TxTotalCount
    (0x0035, 0x0017), // TxUnicastCount
    (0x0035, 0x0018), // TxBroadcastCount
    (0x0035, 0x0019), // TxAckRequestedCount
    (0x0035, 0x001A), // TxAckedCount
    (0x0035, 0x001B), // TxNoAckRequestedCount
    (0x0035, 0x001C), // TxDataCount
    (0x0035, 0x001D), // TxDataPollCount
    (0x0035, 0x001E), // TxBeaconCount
    (0x0035, 0x001F), // TxBeaconRequestCount
    (0x0035, 0x0020), // TxOtherCount
    (0x0035, 0x0021), // TxRetryCount
    (0x0035, 0x0022), // TxDirectMaxRetryExpiryCount
    (0x0035, 0x0023), // TxIndirectMaxRetryExpiryCount
    (0x0035, 0x0024), // TxErrCcaCount
    (0x0035, 0x0025), // TxErrAbortCount
    (0x0035, 0x0026), // TxErrBusyChannelCount
    (0x0035, 0x0027), // RxTotalCount
    (0x0035, 0x0028), // RxUnicastCount
    (0x0035, 0x0029), // RxBroadcastCount
    (0x0035, 0x002A), // RxDataCount
    (0x0035, 0x002B), // RxDataPollCount
    (0x0035, 0x002C), // RxBeaconCount
    (0x0035, 0x002D), // RxBeaconRequestCount
    (0x0035, 0x002E), // RxOtherCount
    (0x0035, 0x002F), // RxAddressFilteredCount
    (0x0035, 0x0030), // RxDestAddrFilteredCount
    (0x0035, 0x0031), // RxDuplicatedCount
    (0x0035, 0x0032), // RxErrNoFrameCount
    (0x0035, 0x0033), // RxErrUnknownNeighborCount
    (0x0035, 0x0034), // RxErrInvalidSrcAddrCount
    (0x0035, 0x0035), // RxErrSecCount
    (0x0035, 0x0036), // RxErrFcsCount
    (0x0035, 0x0037), // RxErrOtherCount
    // Wi-Fi Network Diagnostics
    (0x0036, 0x0004), // RSSI
    (0x0036, 0x0005), // BeaconLostCount
    (0x0036, 0x0006), // BeaconRxCount
    (0x0036, 0x0007), // PacketMulticastRxCount
    (0x0036, 0x0008), // PacketMulticastTxCount
    (0x0036, 0x0009), // PacketUnicastRxCount
    (0x0036, 0x000A), // PacketUnicastTxCount
    (0x0036, 0x000B), // CurrentMaxRate
    (0x0036, 0x000C), // OverrunCount
    // Ethernet Network Diagnostics
    (0x0037, 0x0002), // PacketRxCount
    (0x0037, 0x0003), // PacketTxCount
    (0x0037, 0x0004), // TxErrCount
    (0x0037, 0x0005), // CollisionCount
    (0x0037, 0x0006), // OverrunCount
    (0x0037, 0x0007), // CarrierDetect
    (0x0037, 0x0008), // TimeSinceReset
    // Time Synchronization
    (0x0038, 0x0000), // UTCTime
    (0x0038, 0x0007), // LocalTime
    // Operational Credentials
    (0x003E, 0x0000), // NOCs
    (0x003E, 0x0004), // TrustedRootCertificates
    // Group Key Management
    (0x003F, 0x0000), // GroupKeyMap
    // ICD Management
    (0x0046, 0x0004), // ICDCounter
];

/// The `(cluster, command)` IDs of the commands with the Large Message quality.
///
/// The IDL does not carry this quality.
const LARGE_MESSAGE_COMMANDS: &[(u64, u64)] = &[
    // Commodity Price: GetDetailedForecastRequest
    (0x0095, 0x02),
    // Camera AV Stream Management: CaptureSnapshot
    (0x0551, 0x0C),
    // WebRTC Transport Provider: SolicitOffer, ProvideOffer, ProvideAnswer,
    // ProvideICECandidates, EndSession
    (0x0553, 0x00),
    (0x0553, 0x02),
    (0x0553, 0x04),
    (0x0553, 0x05),
    (0x0553, 0x06),
    // WebRTC Transport Requestor: Offer, Answer, ICECandidates, End
    (0x0554, 0x00),
    (0x0554, 0x01),
    (0x0554, 0x02),
    (0x0554, 0x03),
    // Push AV Stream Transport: AllocatePushTransport, FindTransport
    (0x0555, 0x00),
    (0x0555, 0x06),
    // TLS Certificate Management: all commands
    (0x0801, 0x00),
    (0x0801, 0x02),
    (0x0801, 0x04),
    (0x0801, 0x06),
    (0x0801, 0x07),
    (0x0801, 0x09),
    (0x0801, 0x0A),
    (0x0801, 0x0C),
    (0x0801, 0x0E),
    // TLS Client Management: ProvisionEndpoint, FindEndpoint, RemoveEndpoint
    (0x0802, 0x00),
    (0x0802, 0x02),
    (0x0802, 0x04),
];

/// Check whether a given cluster references any types defined in globals.
///
/// Collects all type names referenced in the cluster's struct fields, attribute fields,
/// event fields, and command input/output types, then checks if any of those names
/// correspond to a global type (struct, enum, or bitmap) that is not also defined
/// locally in the cluster.
fn cluster_uses_globals(cluster: &Cluster, globals: &Entities) -> bool {
    let global_names: HashSet<&str> = globals
        .structs
        .iter()
        .map(|s| s.id.as_str())
        .chain(globals.enums.iter().map(|e| e.id.as_str()))
        .chain(globals.bitmaps.iter().map(|b| b.id.as_str()))
        .collect();

    if global_names.is_empty() {
        return false;
    }

    let local_names: HashSet<&str> = cluster
        .entities
        .structs
        .iter()
        .map(|s| s.id.as_str())
        .chain(cluster.entities.enums.iter().map(|e| e.id.as_str()))
        .chain(cluster.entities.bitmaps.iter().map(|b| b.id.as_str()))
        .collect();

    // Collect all type names referenced in fields across structs, attributes, events
    let struct_field_types = cluster
        .entities
        .structs
        .iter()
        .flat_map(|s| s.fields.iter().map(|f| f.field.data_type.name.as_str()));

    let attr_field_types = cluster
        .attributes
        .iter()
        .map(|a| a.field.field.data_type.name.as_str());

    let event_field_types = cluster
        .events
        .iter()
        .flat_map(|e| e.fields.iter().map(|f| f.field.data_type.name.as_str()));

    let command_types = cluster.commands.iter().flat_map(|c| {
        c.input
            .iter()
            .map(|s| s.as_str())
            .chain(core::iter::once(c.output.as_str()))
    });

    struct_field_types
        .chain(attr_field_types)
        .chain(event_field_types)
        .chain(command_types)
        .any(|name| global_names.contains(name) && !local_names.contains(name))
}

pub(crate) const NO_RESPONSE: &str = "DefaultSuccess";
pub(crate) const GLOBAL_ATTR: core::ops::Range<u64> = 0xfff8..0xfffe;

/// Return a TokenStream containing a simple enum with variants for each
/// attribute in the given IDL cluster.
pub fn attribute_id(cluster: &Cluster, context: &IdlGenerateContext) -> TokenStream {
    let krate = context.rs_matter_crate.clone();

    let attributes = cluster.attributes.iter().map(|attr| {
        let attr_name = ident(&idl_attribute_name_to_enum_variant_name(
            &attr.field.field.id,
        ));
        let attr_code = Literal::i64_unsuffixed(attr.field.field.code as i64);

        quote!(
            #attr_name = #attr_code
        )
    });

    let attributes_debug = cluster.attributes.iter().map(|attr| {
        let attr_name = ident(
            &idl_attribute_name_to_enum_variant_name(&attr.field.field.id),
        );
        let attr_name_str = Literal::string(&idl_attribute_name_to_enum_variant_name(&attr.field.field.id));

        quote!(
            AttributeId::#attr_name => write!(f, "{}(0x{:02x})", #attr_name_str, AttributeId::#attr_name as u32)?,
        )
    });

    let attributes_format = cluster.attributes.iter().map(|attr| {
        let attr_name = ident(
            &idl_attribute_name_to_enum_variant_name(&attr.field.field.id),
        );
        let attr_name_str = Literal::string(&idl_attribute_name_to_enum_variant_name(&attr.field.field.id));

        quote!(
            AttributeId::#attr_name => #krate::reexport::defmt::write!(f, "{}(0x{:02x})", #attr_name_str, AttributeId::#attr_name as u32),
        )
    });

    quote!(
        #[doc = "The attribute IDs for the cluster."]
        #[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, #krate::reexport::strum::FromRepr)]
        #[cfg_attr(feature = "defmt", derive(#krate::reexport::defmt::Format))]
        #[repr(u32)]
        pub enum AttributeId {
            #(#attributes),*
        }

        impl core::convert::TryFrom<#krate::dm::AttrId> for AttributeId {
            type Error = #krate::dm::DmError;

            fn try_from(id: #krate::dm::AttrId) -> Result<Self, Self::Error> {
                AttributeId::from_repr(id).ok_or_else(|| #krate::dm::DmErrorCode::Status(#krate::im::ImStatusErrorCode::UnsupportedAttribute).into())
            }
        }

        impl core::fmt::Debug for MetadataDebug<(AttributeId, bool)> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "Attr::")?;

                match self.0.0 {
                    #(#attributes_debug)*
                }

                if self.0.1 {
                    write!(f, "::Write")
                } else {
                    write!(f, "::Read")
                }
            }
        }

        #[cfg(feature = "defmt")]
        impl #krate::reexport::defmt::Format for MetadataDebug<(AttributeId, bool)> {
            fn format(&self, f: #krate::reexport::defmt::Formatter<'_>) {
                #krate::reexport::defmt::write!(f, "Attr::");

                match self.0.0 {
                    #(#attributes_format)*
                }

                if self.0.1 {
                    #krate::reexport::defmt::write!(f, "::Write")
                } else {
                    #krate::reexport::defmt::write!(f, "::Read")
                }
            }
        }
    )
}

/// Return a TokenStream containing a simple enum with variants for each
/// command in the given IDL cluster.
pub fn command_id(cluster: &Cluster, context: &IdlGenerateContext) -> TokenStream {
    let krate = context.rs_matter_crate.clone();

    let commands = cluster
        .commands
        .iter()
        .map(|cmd| {
            let cmd_name = ident(&cmd.id);
            let cmd_code = Literal::i64_unsuffixed(cmd.code as i64);

            quote!(
                #cmd_name = #cmd_code
            )
        })
        .collect::<Vec<_>>();

    let commands_debug = cluster.commands.iter().map(|cmd| {
        let cmd_name = ident(&cmd.id);
        let cmd_name_str = Literal::string(&cmd.id);

        quote!(
            CommandId::#cmd_name => write!(f, "{}(0x{:02x})", #cmd_name_str, CommandId::#cmd_name as u32)?,
        )
    });

    let commands_format = cluster.commands.iter().map(|cmd| {
        let cmd_name = ident(&cmd.id);
        let cmd_name_str = Literal::string(&cmd.id);

        quote!(
            CommandId::#cmd_name => #krate::reexport::defmt::write!(f, "{}(0x{:02x})", #cmd_name_str, CommandId::#cmd_name as u32),
        )
    });

    let repr = if !commands.is_empty() {
        quote!(#[repr(u32)])
    } else {
        quote!()
    };

    let try_from = if !commands.is_empty() {
        quote!(
            impl core::convert::TryFrom<#krate::dm::CmdId> for CommandId {
                type Error = #krate::dm::DmError;

                fn try_from(id: #krate::dm::CmdId) -> Result<Self, Self::Error> {
                    CommandId::from_repr(id).ok_or_else(|| #krate::dm::DmErrorCode::Status(#krate::im::ImStatusErrorCode::UnsupportedCommand).into())
                }
            }
        )
    } else {
        quote!(
            impl core::convert::TryFrom<#krate::dm::CmdId> for CommandId {
                type Error = #krate::dm::DmError;

                fn try_from(id: #krate::dm::CmdId) -> Result<Self, Self::Error> {
                    Err(#krate::dm::DmErrorCode::Status(#krate::im::ImStatusErrorCode::UnsupportedCommand).into())
                }
            }
        )
    };

    quote!(
        #[doc = "The command IDs for the cluster."]
        #[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, #krate::reexport::strum::FromRepr)]
        #[cfg_attr(feature = "defmt", derive(#krate::reexport::defmt::Format))]
        #repr
        pub enum CommandId {
            #(#commands),*
        }

        #try_from

        impl core::fmt::Debug for MetadataDebug<CommandId> {
            #[allow(unreachable_code)]
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "Cmd::")?;

                match self.0 {
                    #(#commands_debug)*
                }

                write!(f, "::Invoke")
            }
        }

        #[cfg(feature = "defmt")]
        impl #krate::reexport::defmt::Format for MetadataDebug<CommandId> {
            #[allow(unreachable_code)]
            fn format(&self, f: #krate::reexport::defmt::Formatter<'_>) {
                #krate::reexport::defmt::write!(f, "Cmd::");

                match self.0 {
                    #(#commands_format)*
                }

                #krate::reexport::defmt::write!(f, "::Invoke")
            }
        }
    )
}

/// Return a TokenStream containing a simple enum with variants for each
/// command response in the given IDL cluster.
pub fn command_response_id(entities: &EntityContext, context: &IdlGenerateContext) -> TokenStream {
    let krate = context.rs_matter_crate.clone();

    let command_responses = entities
        .structs()
        .filter_map(|s| {
            if let StructType::Response(code) = s.struct_type {
                let cmd_name = ident(&s.id);
                let cmd_code = Literal::i64_unsuffixed(code as i64);
                Some(quote!(
                    #cmd_name = #cmd_code
                ))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();

    let command_responses_debug = entities.structs().filter_map(|s| {
        if let StructType::Response(_) = s.struct_type {
            let cmd_name = ident(&s.id);
            let cmd_name_str = Literal::string(&s.id);
            Some(quote!(
                CommandResponseId::#cmd_name => write!(f, "{}(0x{:02x})", #cmd_name_str, CommandResponseId::#cmd_name as u32)?,
            ))
        } else {
            None
        }
    });

    let command_responses_format = entities.structs().filter_map(|s| {
        if let StructType::Response(_) = s.struct_type {
            let cmd_name = ident(&s.id);
            let cmd_name_str = Literal::string(&s.id);
            Some(quote!(
                CommandResponseId::#cmd_name => #krate::reexport::defmt::write!(f, "{}(0x{:02x})", #cmd_name_str, CommandResponseId::#cmd_name as u32),
            ))
        } else {
            None
        }
    });

    let repr = if !command_responses.is_empty() {
        quote!(#[repr(u32)])
    } else {
        quote!()
    };

    let try_from = if !command_responses.is_empty() {
        quote!(
            impl core::convert::TryFrom<#krate::dm::CmdId> for CommandResponseId {
                type Error = #krate::dm::DmError;

                fn try_from(id: #krate::dm::CmdId) -> Result<Self, Self::Error> {
                    CommandResponseId::from_repr(id).ok_or_else(|| #krate::dm::DmErrorCode::Status(#krate::im::ImStatusErrorCode::UnsupportedCommand).into())
                }
            }
        )
    } else {
        quote!(
            impl core::convert::TryFrom<#krate::dm::CmdId> for CommandResponseId {
                type Error = #krate::dm::DmError;

                fn try_from(id: #krate::dm::CmdId) -> Result<Self, Self::Error> {
                    Err(#krate::dm::DmErrorCode::Status(#krate::im::ImStatusErrorCode::UnsupportedCommand).into())
                }
            }
        )
    };

    quote!(
        #[doc = "The command response IDs for the cluster."]
        #[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, #krate::reexport::strum::FromRepr)]
        #[cfg_attr(feature = "defmt", derive(#krate::reexport::defmt::Format))]
        #repr
        pub enum CommandResponseId {
            #(#command_responses),*
        }

        impl core::fmt::Debug for MetadataDebug<CommandResponseId> {
            #[allow(unreachable_code)]
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "Cmd::")?;

                match self.0 {
                    #(#command_responses_debug)*
                }

                write!(f, "::Response")
            }
        }

        #[cfg(feature = "defmt")]
        impl #krate::reexport::defmt::Format for MetadataDebug<CommandResponseId> {
            #[allow(unreachable_code)]
            fn format(&self, f: #krate::reexport::defmt::Formatter<'_>) {
                #krate::reexport::defmt::write!(f, "Cmd::");

                match self.0 {
                    #(#command_responses_format)*
                }

                #krate::reexport::defmt::write!(f, "::Response")
            }
        }

        #try_from
    )
}

/// Return a TokenStream containing a simple enum with variants for each
/// event in the given IDL cluster.
pub fn event_id(cluster: &Cluster, context: &IdlGenerateContext) -> TokenStream {
    let krate = context.rs_matter_crate.clone();

    let events = cluster
        .events
        .iter()
        .map(|event| {
            let event_name = ident(&event.id);
            let event_code = Literal::i64_unsuffixed(event.code as i64);

            quote!(
                #event_name = #event_code
            )
        })
        .collect::<Vec<_>>();

    let events_debug = cluster.events.iter().map(|event| {
        let event_name = ident(&event.id);
        let event_name_str = Literal::string(&event.id);

        quote!(
            EventId::#event_name => write!(f, "{}(0x{:02x})", #event_name_str, EventId::#event_name as u32)?,
        )
    });

    let events_format = cluster.events.iter().map(|event| {
        let event_name = ident(&event.id);
        let event_name_str = Literal::string(&event.id);

        quote!(
            EventId::#event_name => #krate::reexport::defmt::write!(f, "{}(0x{:02x})", #event_name_str, EventId::#event_name as u32),
        )
    });

    let repr = if !events.is_empty() {
        quote!(#[repr(u32)])
    } else {
        quote!()
    };

    let try_from = if !events.is_empty() {
        quote!(
            impl core::convert::TryFrom<#krate::dm::EventId> for EventId {
                type Error = #krate::dm::DmError;

                fn try_from(id: #krate::dm::EventId) -> Result<Self, Self::Error> {
                    EventId::from_repr(id).ok_or_else(|| #krate::dm::DmErrorCode::Status(#krate::im::ImStatusErrorCode::UnsupportedEvent).into())
                }
            }
        )
    } else {
        quote!(
            impl core::convert::TryFrom<#krate::dm::EventId> for EventId {
                type Error = #krate::dm::DmError;

                fn try_from(id: #krate::dm::EventId) -> Result<Self, Self::Error> {
                    Err(#krate::dm::DmErrorCode::Status(#krate::im::ImStatusErrorCode::UnsupportedEvent).into())
                }
            }
        )
    };

    quote!(
        #[doc = "The event IDs for the cluster."]
        #[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, #krate::reexport::strum::FromRepr)]
        #[cfg_attr(feature = "defmt", derive(#krate::reexport::defmt::Format))]
        #repr
        pub enum EventId {
            #(#events),*
        }

        #try_from

        impl core::fmt::Debug for MetadataDebug<EventId> {
            #[allow(unreachable_code)]
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "Event::")?;

                match self.0 {
                    #(#events_debug)*
                }

                write!(f, "::Emit")
            }
        }

        #[cfg(feature = "defmt")]
        impl #krate::reexport::defmt::Format for MetadataDebug<EventId> {
            #[allow(unreachable_code)]
            fn format(&self, f: #krate::reexport::defmt::Formatter<'_>) {
                #krate::reexport::defmt::write!(f, "Event::");

                match self.0 {
                    #(#events_format)*
                }

                #krate::reexport::defmt::write!(f, "::Emit")
            }
        }
    )
}

/// Return a TokenStream containing a `ClusterConf` enum that allows the user to configure the `Cluster` instance
/// corresponding to the given IDL cluster.
///
/// The `Cluster` instance contains the cluster ID, revision, feature map, attributes, accepted commands, and generated commands
/// - basically, the cluster meta-data that `rs-matter` needs in order do path expansion and access checks on the cluster.
pub fn cluster(cluster: &Cluster, globals: &Entities, context: &IdlGenerateContext) -> TokenStream {
    let krate = context.rs_matter_crate.clone();

    let attributes = cluster.attributes.iter().map(|attr| {
        let attr_name = ident(
            &idl_attribute_name_to_enum_variant_name(&attr.field.field.id),
        );

        if attr.is_read_only && attr.is_write_only {
            panic!("Attribute {} cannot be both read-only and write-only", attr_name);
        }

        let rw = if !attr.is_read_only && !attr.is_write_only {
            quote!(#krate::dm::Access::READ.union(#krate::dm::Access::WRITE))
        } else if attr.is_read_only {
            quote!(#krate::dm::Access::READ)
        } else {
            quote!(#krate::dm::Access::WRITE)
        };

        let (acl, needs_view) = if !attr.is_read_only && !attr.is_write_only {
            if attr.read_acl != attr.write_acl && !matches!(attr.read_acl, AccessPrivilege::View) || matches!(attr.write_acl, AccessPrivilege::View) {
                // These cases are not currently supported by the `Access` bitmask
                panic!("Unsupported access patern: attribute {attr_name} has {:?} read access and {:?} write access", attr.read_acl, attr.write_acl);
            }

            (attr.write_acl, attr.read_acl != attr.write_acl)
        } else if attr.is_read_only {
            (attr.read_acl, false)
        } else {
            if matches!(attr.write_acl, AccessPrivilege::View) {
                panic!("Unsupported access pattern: attribute {attr_name} is write-only but has View write access");
            }

            (attr.write_acl, false)
        };

        let mut acl = match acl {
            AccessPrivilege::View => quote!(#krate::dm::Access::NEED_VIEW),
            AccessPrivilege::Operate => quote!(#krate::dm::Access::NEED_OPERATE.union(#krate::dm::Access::NEED_MANAGE.union(#krate::dm::Access::NEED_ADMIN))),
            AccessPrivilege::Manage => quote!(#krate::dm::Access::NEED_MANAGE.union(#krate::dm::Access::NEED_ADMIN)),
            AccessPrivilege::Administer => quote!(#krate::dm::Access::NEED_ADMIN),
        };

        if needs_view {
            acl = quote!(#acl.union(#krate::dm::Access::NEED_VIEW));
        }

        let mut access = quote!(#rw.union(#acl));

        if attr.is_timed_write {
            access = quote!(#access.union(#krate::dm::Access::TIMED_ONLY));
        }

        if attr.field.is_fabric_sensitive {
            access = quote!(#access.union(#krate::dm::Access::FAB_SENSITIVE));
        }

        let mut quality = if attr.field.field.data_type.is_list {
            if attr.field.is_optional {
                quote!(#krate::dm::Quality::OA)
            } else {
                quote!(#krate::dm::Quality::A)
            }
        } else if attr.field.is_optional {
            quote!(#krate::dm::Quality::O)
        } else {
            quote!(#krate::dm::Quality::NONE)
        };

        if CHANGES_OMITTED_ATTRIBUTES.contains(&(cluster.code, attr.field.field.code)) {
            quality = quote!(#quality.union(#krate::dm::Quality::CHANGES_OMITTED));
        }

        // TODO: Fabric Scoped seems to be on the struct level

        quote!(
            #krate::dm::Attribute::new(
                AttributeId::#attr_name as _,
                #access,
                #quality
            ),
        )
    });

    let commands = cluster.commands.iter().map(|cmd| {
        let cmd_name = ident(&cmd.id);

        let mut access = match cmd.access {
            AccessPrivilege::View => panic!("Unsupported command access: {:?}", cmd.access),
            AccessPrivilege::Operate => quote!(#krate::dm::Access::WO),
            AccessPrivilege::Manage => quote!(#krate::dm::Access::WM),
            AccessPrivilege::Administer => quote!(#krate::dm::Access::WA),
        };

        if cmd.is_timed {
            access = quote!(#access.union(#krate::dm::Access::TIMED_ONLY));
        }

        if cmd.is_fabric_scoped {
            access = quote!(#access.union(#krate::dm::Access::FAB_SCOPED));
        }

        if LARGE_MESSAGE_COMMANDS.contains(&(cluster.code, cmd.code)) {
            access = quote!(#access.union(#krate::dm::Access::LARGE_MESSAGE));
        }

        let resp_id = if cmd.output != NO_RESPONSE {
            let cmd_name = ident(&cmd.output);

            quote!(Some(CommandResponseId::#cmd_name as _))
        } else {
            quote!(None)
        };

        quote!(
            #krate::dm::Command::new(
                CommandId::#cmd_name as _,
                #resp_id,
                #access,
            ),
        )
    });

    let events = cluster.events.iter().map(|event| {
        let event_name = ident(&event.id);

        let access = match event.access {
            AccessPrivilege::View => quote!(#krate::dm::Access::NEED_VIEW),
            AccessPrivilege::Operate => quote!(#krate::dm::Access::NEED_OPERATE.union(#krate::dm::Access::NEED_MANAGE.union(#krate::dm::Access::NEED_ADMIN))),
            AccessPrivilege::Manage => quote!(#krate::dm::Access::NEED_MANAGE.union(#krate::dm::Access::NEED_ADMIN)),
            AccessPrivilege::Administer => quote!(#krate::dm::Access::NEED_ADMIN),
        };

        let mut access = quote!(#krate::dm::Access::READ.union(#access));

        if event.is_fabric_sensitive {
            access = quote!(#access.union(#krate::dm::Access::FAB_SENSITIVE));
        }

        quote!(
            #krate::dm::Event::new(
                EventId::#event_name as _,
                #access,
            ),
        )
    });

    let cluster_id = Literal::u32_unsuffixed(cluster.code as u32);
    let cluster_revision = Literal::u16_unsuffixed(cluster.revision as u16);
    let import_globals = if cluster_uses_globals(cluster, globals) {
        // The cluster modules are next to the `globals` module
        quote!(
            use super::globals::*;
        )
    } else {
        quote!()
    };

    quote!(
        #import_globals
        #[doc = "The cluster metadata. By default, all cluster attributes, commands and events are allowed, and the revision is the latest one. Use `Cluster::with_*` to reconfigure."]
        pub const FULL_CLUSTER: #krate::dm::Cluster<'static> = #krate::dm::Cluster::new(
            #cluster_id,
            #cluster_revision,
            0,
            &[#(#attributes)*],
            &[#(#commands)*],
            &[#(#events)*],
            |_, _, _| true,
            |_, _, _| true,
            |_, _, _| true,
        );

        #[doc = "A helper struct to generate the cluster debug info."]
        struct MetadataDebug<T>(pub T);
    )
}

#[cfg(test)]
mod tests {
    use assert_tokenstreams_eq::assert_tokenstreams_eq;
    use quote::quote;

    use crate::idl::{
        tests::{get_cluster_named, parse_idl},
        IdlGenerateContext, CSA_STANDARD_CLUSTERS_IDL_V1_6_1_0,
    };

    use super::{cluster, CHANGES_OMITTED_ATTRIBUTES};

    /// Each of [`CHANGES_OMITTED_ATTRIBUTES`] is an attribute of the IDL.
    #[test]
    fn changes_omitted_attributes_exist() {
        let idl = parse_idl(CSA_STANDARD_CLUSTERS_IDL_V1_6_1_0);

        for &(cluster_id, attr_id) in CHANGES_OMITTED_ATTRIBUTES {
            let cluster = idl
                .clusters
                .iter()
                .find(|cluster| cluster.code == cluster_id)
                .unwrap_or_else(|| panic!("cluster {cluster_id:#06x}"));

            assert!(
                cluster
                    .attributes
                    .iter()
                    .any(|attr| attr.field.field.code == attr_id),
                "attribute {attr_id:#06x} of cluster {cluster_id:#06x}"
            );
        }
    }

    #[test]
    fn test_cluster() {
        let idl = parse_idl(
            "
              cluster OnOff = 6 {
                revision 6;

                enum DelayedAllOffEffectVariantEnum : enum8 {
                  kDelayedOffFastFade = 0;
                  kNoFade = 1;
                  kDelayedOffSlowFade = 2;
                }

                enum DyingLightEffectVariantEnum : enum8 {
                  kDyingLightFadeOff = 0;
                }

                enum EffectIdentifierEnum : enum8 {
                  kDelayedAllOff = 0;
                  kDyingLight = 1;
                }

                enum StartUpOnOffEnum : enum8 {
                  kOff = 0;
                  kOn = 1;
                  kToggle = 2;
                }

                bitmap Feature : bitmap32 {
                  kLighting = 0x1;
                  kDeadFrontBehavior = 0x2;
                  kOffOnly = 0x4;
                }

                bitmap OnOffControlBitmap : bitmap8 {
                  kAcceptOnlyWhenOn = 0x1;
                }

                readonly attribute boolean onOff = 0;
                readonly attribute optional boolean globalSceneControl = 16384;
                attribute optional int16u onTime = 16385;
                attribute optional int16u offWaitTime = 16386;
                attribute access(write: manage) optional nullable StartUpOnOffEnum startUpOnOff = 16387;
                readonly attribute command_id generatedCommandList[] = 65528;
                readonly attribute command_id acceptedCommandList[] = 65529;
                readonly attribute event_id eventList[] = 65530;
                readonly attribute attrib_id attributeList[] = 65531;
                readonly attribute bitmap32 featureMap = 65532;
                readonly attribute int16u clusterRevision = 65533;

                request struct OffWithEffectRequest {
                  EffectIdentifierEnum effectIdentifier = 0;
                  enum8 effectVariant = 1;
                }

                request struct OnWithTimedOffRequest {
                  OnOffControlBitmap onOffControl = 0;
                  int16u onTime = 1;
                  int16u offWaitTime = 2;
                }

                /** On receipt of this command, a device SHALL enter its ‘Off’ state. This state is device dependent, but it is recommended that it is used for power off or similar functions. On receipt of the Off command, the OnTime attribute SHALL be set to 0. */
                command Off(): DefaultSuccess = 0;
                /** On receipt of this command, a device SHALL enter its ‘On’ state. This state is device dependent, but it is recommended that it is used for power on or similar functions. On receipt of the On command, if the value of the OnTime attribute is equal to 0, the device SHALL set the OffWaitTime attribute to 0. */
                command On(): DefaultSuccess = 1;
                /** On receipt of this command, if a device is in its ‘Off’ state it SHALL enter its ‘On’ state. Otherwise, if it is in its ‘On’ state it SHALL enter its ‘Off’ state. On receipt of the Toggle command, if the value of the OnOff attribute is equal to FALSE and if the value of the OnTime attribute is equal to 0, the device SHALL set the OffWaitTime attribute to 0. If the value of the OnOff attribute is equal to TRUE, the OnTime attribute SHALL be set to 0. */
                command Toggle(): DefaultSuccess = 2;
                /** The OffWithEffect command allows devices to be turned off using enhanced ways of fading. */
                command OffWithEffect(OffWithEffectRequest): DefaultSuccess = 64;
                /** The OnWithRecallGlobalScene command allows the recall of the settings when the device was turned off. */
                command OnWithRecallGlobalScene(): DefaultSuccess = 65;
                /** The OnWithTimedOff command allows devices to be turned on for a specific duration with a guarded off duration so that SHOULD the device be subsequently switched off, further OnWithTimedOff commands, received during this time, are prevented from turning the devices back on. */
                command OnWithTimedOff(OnWithTimedOffRequest): DefaultSuccess = 66;
              }
        ",
        );

        let cluster_meta = get_cluster_named(&idl, "OnOff").expect("Cluster exists");
        let context = IdlGenerateContext::new("rs_matter_crate");

        // panic!("====\n{}\n====", &cluster(cluster_meta, &context));

        assert_tokenstreams_eq!(
            &cluster(cluster_meta, &idl.globals, &context),
            &quote!(
                #[doc = "The cluster metadata. By default, all cluster attributes, commands and events are allowed, and the revision is the latest one. Use `Cluster::with_*` to reconfigure."]
                pub const FULL_CLUSTER: rs_matter_crate::dm::Cluster<'static> =
                    rs_matter_crate::dm::Cluster::new(
                        6,
                        6,
                        0,
                        &[
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::OnOff as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                rs_matter_crate::dm::Quality::NONE,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::GlobalSceneControl as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                rs_matter_crate::dm::Quality::O,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::OnTime as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::WRITE)
                                    .union(
                                        rs_matter_crate::dm::Access::NEED_OPERATE
                                            .union(
                                                rs_matter_crate::dm::Access::NEED_MANAGE
                                                    .union(rs_matter_crate::dm::Access::NEED_ADMIN),
                                            )
                                            .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                    ),
                                rs_matter_crate::dm::Quality::O,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::OffWaitTime as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::WRITE)
                                    .union(
                                        rs_matter_crate::dm::Access::NEED_OPERATE
                                            .union(
                                                rs_matter_crate::dm::Access::NEED_MANAGE
                                                    .union(rs_matter_crate::dm::Access::NEED_ADMIN),
                                            )
                                            .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                    ),
                                rs_matter_crate::dm::Quality::O,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::StartUpOnOff as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::WRITE)
                                    .union(
                                        rs_matter_crate::dm::Access::NEED_MANAGE
                                            .union(rs_matter_crate::dm::Access::NEED_ADMIN)
                                            .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                    ),
                                rs_matter_crate::dm::Quality::O,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::GeneratedCommandList as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                rs_matter_crate::dm::Quality::A,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::AcceptedCommandList as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                rs_matter_crate::dm::Quality::A,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::EventList as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                rs_matter_crate::dm::Quality::A,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::AttributeList as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                rs_matter_crate::dm::Quality::A,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::FeatureMap as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                rs_matter_crate::dm::Quality::NONE,
                            ),
                            rs_matter_crate::dm::Attribute::new(
                                AttributeId::ClusterRevision as _,
                                rs_matter_crate::dm::Access::READ
                                    .union(rs_matter_crate::dm::Access::NEED_VIEW),
                                rs_matter_crate::dm::Quality::NONE,
                            ),
                        ],
                        &[
                            rs_matter_crate::dm::Command::new(
                                CommandId::Off as _,
                                None,
                                rs_matter_crate::dm::Access::WO,
                            ),
                            rs_matter_crate::dm::Command::new(
                                CommandId::On as _,
                                None,
                                rs_matter_crate::dm::Access::WO,
                            ),
                            rs_matter_crate::dm::Command::new(
                                CommandId::Toggle as _,
                                None,
                                rs_matter_crate::dm::Access::WO,
                            ),
                            rs_matter_crate::dm::Command::new(
                                CommandId::OffWithEffect as _,
                                None,
                                rs_matter_crate::dm::Access::WO,
                            ),
                            rs_matter_crate::dm::Command::new(
                                CommandId::OnWithRecallGlobalScene as _,
                                None,
                                rs_matter_crate::dm::Access::WO,
                            ),
                            rs_matter_crate::dm::Command::new(
                                CommandId::OnWithTimedOff as _,
                                None,
                                rs_matter_crate::dm::Access::WO,
                            ),
                        ],
                        &[],
                        |_, _, _| true,
                        |_, _, _| true,
                        |_, _, _| true,
                    );
                #[doc = "A helper struct to generate the cluster debug info."]
                struct MetadataDebug<T>(pub T);
            )
        );
    }
}
