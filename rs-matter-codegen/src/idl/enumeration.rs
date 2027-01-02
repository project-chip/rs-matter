/*
 * Copyright (c) 2025-2027 Project CHIP Authors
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

//! A module for generating Rust types corresponding to enum definitions in an IDL cluster.

use proc_macro2::{Literal, TokenStream};
use quote::{format_ident, quote};

use super::id::{ident, idl_id_to_enum_variant_name};
use super::parser::Enum;
use super::IdlGenerateContext;

/// Create the token stream corresponding to all enum definitions in the provided IDL cluster.
pub fn enums(enums: &[Enum], context: &IdlGenerateContext) -> TokenStream {
    let enums = enums.iter().map(|c| enumeration(c, context));

    quote!(
        #(#enums)*
    )
}

/// Create the token stream corresponding to an enum definition.
///
/// Essentially `enum Foo { kValue.... = ...}`
fn enumeration(e: &Enum, context: &IdlGenerateContext) -> TokenStream {
    let (base_type, base_type_str) = match e.base_type.as_ref() {
        "enum8" => (quote!(u8), Literal::string("u8")),
        "enum16" => (quote!(u16), Literal::string("u16")),
        other => panic!("Unknown enumeration base type {other}"),
    };
    let name = ident(&e.id);

    let items = e.entries.iter().map(|c| {
        let constant_name = ident(&idl_id_to_enum_variant_name(&c.id));
        let constant_value = Literal::i64_unsuffixed(c.code as i64);
        quote!(
            #[enumval(#constant_value)]
            #constant_name = #constant_value
        )
    });
    let krate = context.rs_matter_crate.clone();
    let cluster_status = is_cluster_status(e).then(|| cluster_status_error(e, context));

    quote!(
        #[derive(Debug, PartialEq, Eq, Copy, Clone, Hash, #krate::tlv::FromTLV, #krate::tlv::ToTLV)]
        #[tlvargs(datatype = #base_type_str)]
        #[cfg_attr(feature = "defmt", derive(#krate::reexport::defmt::Format))]
        #[repr(#base_type)]
        pub enum #name {
            #(#items),*
        }

        #cluster_status
    )
}

/// Whether the enum has the status codes that only its cluster uses.
///
/// Such an enum has one of the two names below, and its values are in the range for these codes.
/// The RVC mode clusters have an enum of this name too, but its values are for the response of
/// their command.
fn is_cluster_status(e: &Enum) -> bool {
    matches!(e.id.as_str(), "StatusCode" | "StatusCodeEnum")
        && e.entries.iter().all(|c| (0x02..=0x10).contains(&c.code))
}

/// Create the conversions of the status codes of a cluster into `DmErrorCode` and `DmError`, so
/// that a handler or a hook can fail with one of them, e.g. `Err(StatusCode::Busy.into())`, and
/// the way back for a client, which gets the code of `ImClientErrorCode::cluster_status`.
fn cluster_status_error(e: &Enum, context: &IdlGenerateContext) -> TokenStream {
    let krate = context.rs_matter_crate.clone();
    let name = ident(&e.id);

    let arms = e.entries.iter().map(|c| {
        let status = ident(&idl_id_to_enum_variant_name(&c.id));
        let code = format_ident!("ClusterSpecific{:02X}", c.code);
        quote!(#name::#status => Self::#code)
    });
    let arms_back = e.entries.iter().map(|c| {
        let status = ident(&idl_id_to_enum_variant_name(&c.id));
        let value = Literal::i64_unsuffixed(c.code as i64);
        quote!(#value => Some(Self::#status))
    });

    quote!(
        impl #name {
            /// The status code that the peer failed an operation on this cluster with, from
            /// the `cluster_status` of an error or of a response. `None` if this cluster has
            /// no such code.
            pub const fn from_cluster_status(status: ::core::num::NonZeroU8) -> Option<Self> {
                match status.get() {
                    #(#arms_back,)*
                    _ => None,
                }
            }
        }

        impl From<#name> for #krate::dm::DmErrorCode {
            fn from(status: #name) -> Self {
                match status {
                    #(#arms),*
                }
            }
        }

        impl From<#name> for #krate::dm::DmError {
            #krate::utils::__error_track_caller! {
                fn from(status: #name) -> Self {
                    Self::new(status.into())
                }
            }
        }
    )
}

#[cfg(test)]
mod test {
    use assert_tokenstreams_eq::assert_tokenstreams_eq;

    use quote::quote;

    use crate::idl::tests::{get_cluster_named, parse_idl};
    use crate::idl::IdlGenerateContext;

    use super::enums;

    #[test]
    fn test_enums() {
        let idl = parse_idl(
            "
              enum GlobalEnum : enum8 {
                kDefault = 0 [spec_name = \"Def\"];
                kOn = 1;
                kError = 2;
              }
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
                  kOff = 0 [spec_name = \"Def\"];
                  kOn = 1;
                  kToggle = 2;
                }

                shared enum SharedEnum : enum8 {
                  kSharedOff = 0;
                  kSharedOn = 1;
                }
            }
        ",
        );
        let cluster = get_cluster_named(&idl, "OnOff").expect("Cluster exists");
        let context = IdlGenerateContext::new("rs_matter_crate");

        // panic!("====\n{}\n====", &enums(&EntityContext::new(Some(&cluster.entities), &idl.globals), &context));

        assert_tokenstreams_eq!(
            &enums(&cluster.entities.enums, &context),
            &quote!(
                #[derive(
                    Debug,
                    PartialEq,
                    Eq,
                    Copy,
                    Clone,
                    Hash,
                    rs_matter_crate :: tlv :: FromTLV,
                    rs_matter_crate :: tlv :: ToTLV,
                )]
                #[tlvargs(datatype = "u8")]
                #[cfg_attr(feature = "defmt", derive(rs_matter_crate::reexport::defmt::Format))]
                #[repr(u8)]
                pub enum DelayedAllOffEffectVariantEnum {
                    #[enumval(0)]
                    DelayedOffFastFade = 0,
                    #[enumval(1)]
                    NoFade = 1,
                    #[enumval(2)]
                    DelayedOffSlowFade = 2,
                }
                #[derive(
                    Debug,
                    PartialEq,
                    Eq,
                    Copy,
                    Clone,
                    Hash,
                    rs_matter_crate :: tlv :: FromTLV,
                    rs_matter_crate :: tlv :: ToTLV,
                )]
                #[tlvargs(datatype = "u8")]
                #[cfg_attr(feature = "defmt", derive(rs_matter_crate::reexport::defmt::Format))]
                #[repr(u8)]
                pub enum DyingLightEffectVariantEnum {
                    #[enumval(0)]
                    DyingLightFadeOff = 0,
                }
                #[derive(
                    Debug,
                    PartialEq,
                    Eq,
                    Copy,
                    Clone,
                    Hash,
                    rs_matter_crate :: tlv :: FromTLV,
                    rs_matter_crate :: tlv :: ToTLV,
                )]
                #[tlvargs(datatype = "u8")]
                #[cfg_attr(feature = "defmt", derive(rs_matter_crate::reexport::defmt::Format))]
                #[repr(u8)]
                pub enum EffectIdentifierEnum {
                    #[enumval(0)]
                    DelayedAllOff = 0,
                    #[enumval(1)]
                    DyingLight = 1,
                }
                #[derive(
                    Debug,
                    PartialEq,
                    Eq,
                    Copy,
                    Clone,
                    Hash,
                    rs_matter_crate :: tlv :: FromTLV,
                    rs_matter_crate :: tlv :: ToTLV,
                )]
                #[tlvargs(datatype = "u8")]
                #[cfg_attr(feature = "defmt", derive(rs_matter_crate::reexport::defmt::Format))]
                #[repr(u8)]
                pub enum StartUpOnOffEnum {
                    #[enumval(0)]
                    Off = 0,
                    #[enumval(1)]
                    On = 1,
                    #[enumval(2)]
                    Toggle = 2,
                }
            )
        );
    }

    #[test]
    fn test_cluster_status() {
        let idl = parse_idl(
            "
              cluster AdministratorCommissioning = 60 {
                revision 1;

                enum StatusCode : enum8 {
                  kBusy = 2;
                  kLast = 16;
                }
              }
              cluster RvcRunMode = 84 {
                revision 1;

                enum StatusCode : enum8 {
                  kStuck = 65;
                }
              }
        ",
        );
        let context = IdlGenerateContext::new("rs_matter_crate");
        let generated = |name: &str| {
            let cluster = get_cluster_named(&idl, name).expect("Cluster exists");

            enums(&cluster.entities.enums, &context)
        };

        assert_tokenstreams_eq!(
            &generated("AdministratorCommissioning"),
            &quote!(
                #[derive(
                    Debug,
                    PartialEq,
                    Eq,
                    Copy,
                    Clone,
                    Hash,
                    rs_matter_crate :: tlv :: FromTLV,
                    rs_matter_crate :: tlv :: ToTLV,
                )]
                #[tlvargs(datatype = "u8")]
                #[cfg_attr(feature = "defmt", derive(rs_matter_crate::reexport::defmt::Format))]
                #[repr(u8)]
                pub enum StatusCode {
                    #[enumval(2)]
                    Busy = 2,
                    #[enumval(16)]
                    Last = 16,
                }

                impl StatusCode {
                    /// The status code that the peer failed an operation on this cluster with, from
                    /// the `cluster_status` of an error or of a response. `None` if this cluster has
                    /// no such code.
                    pub const fn from_cluster_status(
                        status: ::core::num::NonZeroU8,
                    ) -> Option<Self> {
                        match status.get() {
                            2 => Some(Self::Busy),
                            16 => Some(Self::Last),
                            _ => None,
                        }
                    }
                }

                impl From<StatusCode> for rs_matter_crate::dm::DmErrorCode {
                    fn from(status: StatusCode) -> Self {
                        match status {
                            StatusCode::Busy => Self::ClusterSpecific02,
                            StatusCode::Last => Self::ClusterSpecific10,
                        }
                    }
                }

                impl From<StatusCode> for rs_matter_crate::dm::DmError {
                    rs_matter_crate::utils::__error_track_caller! {
                        fn from(status: StatusCode) -> Self {
                            Self::new(status.into())
                        }
                    }
                }
            )
        );

        // Not in the range for the status codes of a cluster
        let rvc = generated("RvcRunMode").to_string();
        assert!(!rvc.contains("DmError") && !rvc.contains("from_cluster_status"));
    }
}
