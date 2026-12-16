/*
 *
 *    Copyright (c) 2025-2026 Project CHIP Authors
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

//! This module contains the implementation of the Group Key Management cluster and its handler.

use core::num::NonZeroU8;

use crate::acl::Accessor;
use crate::crypto::{CanonAeadKeyRef, AEAD_CANON_KEY_LEN};
use crate::dm::{
    ArrayAttributeRead, ArrayAttributeWrite, Cluster, Dataver, InvokeContext, ReadContext,
    WriteContext,
};
use crate::error::{Error, ErrorCode};
use crate::fabric::{
    FabricPersist, GroupKeyMapping, MAX_GROUPS_PER_FABRIC, MAX_GROUP_KEYS_PER_FABRIC,
};
use crate::group_keys::{GroupEpochKeyEntry, GroupKeySet, GROUP_MAX_EPOCH_KEYS};
use crate::tlv::{Nullable, Octets, TLVArray, TLVBuilderParent};
use crate::{with, Matter};
use rs_matter_node::Transaction as _;

pub use crate::dm::clusters::decl::group_key_management::*;

/// The system implementation of a handler for the Group Key Management Matter cluster.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct GrpKeyMgmtHandler<'a> {
    dataver: Dataver,
    matter: &'a Matter<'a>,
}

impl<'a> GrpKeyMgmtHandler<'a> {
    /// Creates a new instance of the `GrpKeyMgmtHandler` with the given `Dataver`,
    /// managing the group keys of `matter`.
    pub const fn new(dataver: Dataver, matter: &'a Matter<'a>) -> Self {
        Self { dataver, matter }
    }

    /// Adapt the handler instance to the generic `rs-matter` `Handler` trait
    pub const fn adapt(self) -> HandlerAdaptor<Self> {
        HandlerAdaptor(self)
    }
}

/// The Group Key Management implementation, backing the group key sets and the
/// group→keyset map on top of the fabric's group state.
///
/// Without the `groups` feature the node has no multicast groups, but the root node
/// still has this cluster, and by default keeps one group key set besides the IPK
/// and one group→keyset map entry per fabric (see [`MAX_GROUP_KEYS_PER_FABRIC`] and
/// [`MAX_GROUPS_PER_FABRIC`]).
///
/// Key set ID 0 is the fabric's IPK (Identity Protection Key). It is not kept in the
/// generic key set list but on the fabric itself (see `Fabric::ipks`): `KeySetWrite`
/// of ID 0 replaces the IPK epoch keys used by CASE, `KeySetRead` of ID 0 reports
/// their start times, and `KeySetRemove` of ID 0 is rejected.
impl ClusterHandler for GrpKeyMgmtHandler<'_> {
    const CLUSTER: Cluster<'static> = FULL_CLUSTER.with_attrs(with!(required));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn group_key_map<P: TLVBuilderParent>(
        &self,
        ctx: impl ReadContext,
        builder: ArrayAttributeRead<GroupKeyMapStructArrayBuilder<P>, GroupKeyMapStructBuilder<P>>,
    ) -> Result<P, Error> {
        let attr = ctx.attr();

        ctx.transaction_id().with_state(self.matter, |state| {
            let fabrics = state
                .fabrics
                .iter()
                .filter(|fabric| !attr.fab_filter || fabric.fab_idx().get() == attr.fab_idx);

            match builder {
                ArrayAttributeRead::ReadAll(mut builder) => {
                    for fabric in fabrics {
                        for entry in fabric.groups().key_map_iter() {
                            builder = builder
                                .push()?
                                .group_id(entry.group_id)?
                                .group_key_set_id(entry.group_key_set_id)?
                                .fabric_index(Some(fabric.fab_idx().get()))?
                                .end()?;
                        }
                    }
                    Ok(builder.end()?)
                }
                ArrayAttributeRead::ReadOne(index, builder) => {
                    let mut index = index as usize;

                    for fabric in fabrics {
                        if let Some(entry) = fabric.groups().key_map_iter().nth(index) {
                            return Ok(builder
                                .group_id(entry.group_id)?
                                .group_key_set_id(entry.group_key_set_id)?
                                .fabric_index(Some(fabric.fab_idx().get()))?
                                .end()?);
                        }

                        index -= fabric.groups().key_map_iter().count();
                    }

                    Err(ErrorCode::ConstraintError.into())
                }
                ArrayAttributeRead::ReadNone(builder) => Ok(builder.end()?),
            }
        })
    }

    #[cfg(feature = "groups")]
    fn group_table<P: TLVBuilderParent>(
        &self,
        ctx: impl ReadContext,
        builder: ArrayAttributeRead<
            GroupInfoMapStructArrayBuilder<P>,
            GroupInfoMapStructBuilder<P>,
        >,
    ) -> Result<P, Error> {
        let attr = ctx.attr();

        ctx.transaction_id().with_state(self.matter, |state| {
            let mut entries = state
                .fabrics
                .iter()
                .filter(|fabric| !attr.fab_filter || fabric.fab_idx().get() == attr.fab_idx)
                .flat_map(|fabric| {
                    fabric
                        .groups()
                        .iter()
                        .map(move |entry| (fabric.fab_idx(), entry))
                });

            match builder {
                ArrayAttributeRead::ReadAll(mut builder) => {
                    for (fab_idx, entry) in entries {
                        let mut endpoints_builder =
                            builder.push()?.group_id(entry.group_id)?.endpoints()?;
                        for &ep in entry.endpoints.iter() {
                            endpoints_builder = endpoints_builder.push(&ep)?;
                        }
                        builder = endpoints_builder
                            .end()?
                            .group_name(Some(entry.group_name.as_str()))?
                            .fabric_index(Some(fab_idx.get()))?
                            .end()?;
                    }
                    Ok(builder.end()?)
                }
                ArrayAttributeRead::ReadOne(index, builder) => {
                    let Some((fab_idx, entry)) = entries.nth(index as usize) else {
                        return Err(ErrorCode::ConstraintError.into());
                    };
                    let mut endpoints_builder = builder.group_id(entry.group_id)?.endpoints()?;
                    for &ep in entry.endpoints.iter() {
                        endpoints_builder = endpoints_builder.push(&ep)?;
                    }
                    Ok(endpoints_builder
                        .end()?
                        .group_name(Some(entry.group_name.as_str()))?
                        .fabric_index(Some(fab_idx.get()))?
                        .end()?)
                }
                ArrayAttributeRead::ReadNone(builder) => Ok(builder.end()?),
            }
        })
    }

    /// Without the `groups` feature there is no group table
    #[cfg(not(feature = "groups"))]
    fn group_table<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: ArrayAttributeRead<
            GroupInfoMapStructArrayBuilder<P>,
            GroupInfoMapStructBuilder<P>,
        >,
    ) -> Result<P, Error> {
        match builder {
            ArrayAttributeRead::ReadAll(builder) => Ok(builder.end()?),
            ArrayAttributeRead::ReadOne(_, _) => Err(ErrorCode::ConstraintError.into()),
            ArrayAttributeRead::ReadNone(builder) => Ok(builder.end()?),
        }
    }

    fn max_groups_per_fabric(&self, _ctx: impl ReadContext) -> Result<u16, Error> {
        Ok(MAX_GROUPS_PER_FABRIC as _)
    }

    fn max_group_keys_per_fabric(&self, _ctx: impl ReadContext) -> Result<u16, Error> {
        // +1 for IPK (key set 0)
        Ok(MAX_GROUP_KEYS_PER_FABRIC as u16 + 1)
    }

    fn set_group_key_map(
        &self,
        ctx: impl WriteContext,
        value: ArrayAttributeWrite<TLVArray<'_, GroupKeyMapStruct<'_>>, GroupKeyMapStruct<'_>>,
    ) -> Result<(), Error> {
        let fab_idx = NonZeroU8::new(ctx.attr().fab_idx).ok_or(ErrorCode::UnsupportedAccess)?;

        let mut persist = FabricPersist::new(ctx.kv());

        ctx.transaction_id().with_state(self.matter, |state| {
            let fabric = state.fabrics.fabric_mut(fab_idx)?;

            match value {
                ArrayAttributeWrite::Replace(list) => {
                    // First validate all entries
                    let mut count: usize = 0;
                    for entry in &list {
                        count += 1;
                        if count > MAX_GROUPS_PER_FABRIC {
                            // A list over capacity answers FAILURE, as the CHIP SDK does
                            // and its `TestGroupKeyManagementCluster` expects. The same
                            // holds for the per-entry appends below, which is how chip-tool
                            // actually writes a list (an empty replacement, then one append
                            // per entry)
                            return Err(ErrorCode::Failure.into());
                        }
                        let entry = entry?;
                        // GroupKeySetID must not be 0
                        if entry.group_key_set_id()? == 0 {
                            return Err(ErrorCode::ConstraintError.into());
                        }
                    }

                    // Now replace all entries
                    let entries = list.into_iter().filter_map(|entry| {
                        let entry = entry.ok()?;
                        Some(GroupKeyMapping {
                            group_id: entry.group_id().ok()?,
                            group_key_set_id: entry.group_key_set_id().ok()?,
                        })
                    });

                    fabric.groups_mut().key_map_replace(entries)?;
                }
                ArrayAttributeWrite::Add(entry) => {
                    // GroupKeySetID must not be 0
                    if entry.group_key_set_id()? == 0 {
                        return Err(ErrorCode::ConstraintError.into());
                    }

                    // `key_map_add` fails only when the map is full. That is
                    // answered with `FAILURE` rather than `RESOURCE_EXHAUSTED`:
                    // it is the status the CHIP SDK gives, and what its
                    // `TestGroupKeyManagementCluster` expects, for the
                    // per-entry appends chip-tool turns a list write into.
                    fabric
                        .groups_mut()
                        .key_map_add(GroupKeyMapping {
                            group_id: entry.group_id().map_err(|_| ErrorCode::InvalidCommand)?,
                            group_key_set_id: entry
                                .group_key_set_id()
                                .map_err(|_| ErrorCode::InvalidCommand)?,
                        })
                        .map_err(|_| ErrorCode::Failure)?;
                }
                _ => {
                    return Err(ErrorCode::InvalidAction.into());
                }
            }

            // NOTE: Not sure this is a spec-compliant behavor:
            // If the failsafe is armed for our fabric, we'll NOT persist the group key changes until commissioning is complete.
            // And we'll LOSE those changes if the failsafe times out before commissioning completes.
            if !state.failsafe.is_armed_for(fab_idx.get()) {
                persist.store(fabric)?;
            }

            self.matter.transport().notify_groups_changed();

            Ok(())
        })?;

        persist.run()
    }

    fn handle_key_set_write(
        &self,
        ctx: impl InvokeContext,
        request: KeySetWriteRequest<'_>,
    ) -> Result<(), Error> {
        let fab_idx = Accessor::for_operation(&ctx, self.matter)?.fab_idx()?;
        let key_set = request.group_key_set()?;

        let group_key_set_id = key_set.group_key_set_id()?;
        let group_key_security_policy = key_set.group_key_security_policy()?;

        // GroupKeySetID 0 is the IPK. The fabric keeps no security policy for it,
        // and `KeySetRead` always reports `TrustFirst`, so accept only that
        if group_key_set_id == 0
            && group_key_security_policy != GroupKeySecurityPolicyEnum::TrustFirst
        {
            return Err(ErrorCode::InvalidCommand.into());
        }

        // Parse nullable epoch keys and start times
        let epoch_key_0 = key_set.epoch_key_0()?;
        let epoch_start_time_0 = key_set.epoch_start_time_0()?;
        let epoch_key_1 = key_set.epoch_key_1()?;
        let epoch_start_time_1 = key_set.epoch_start_time_1()?;
        let epoch_key_2 = key_set.epoch_key_2()?;
        let epoch_start_time_2 = key_set.epoch_start_time_2()?;

        // Validate EpochKey0 must not be null
        let Some(epoch_key_0_val) = epoch_key_0.as_opt_ref() else {
            return Err(ErrorCode::InvalidCommand.into());
        };

        // Validate EpochStartTime0 must not be null
        let Some(&epoch_start_time_0_val) = epoch_start_time_0.as_opt_ref() else {
            return Err(ErrorCode::InvalidCommand.into());
        };

        // Validate EpochStartTime0 must not be 0
        if epoch_start_time_0_val == 0 {
            return Err(ErrorCode::InvalidCommand.into());
        }

        // Validate EpochKey0 length must be 16
        if epoch_key_0_val.0.len() != AEAD_CANON_KEY_LEN {
            return Err(ErrorCode::ConstraintError.into());
        }

        let has_epoch_key_1 = epoch_key_1.as_opt_ref().is_some();
        let has_epoch_start_time_1 = epoch_start_time_1.as_opt_ref().is_some();

        // If one of key1/time1 is present, both must be present
        if has_epoch_key_1 != has_epoch_start_time_1 {
            return Err(ErrorCode::InvalidCommand.into());
        }

        let mut entry = GroupKeySet {
            group_key_set_id,
            group_key_security_policy: group_key_security_policy as u8,
            ..Default::default()
        };

        // Push epoch key 0
        let mut key0 = GroupEpochKeyEntry {
            epoch_key: Default::default(),
            epoch_start_time: epoch_start_time_0_val,
        };
        key0.epoch_key
            .try_load_from_slice(epoch_key_0_val.0)
            .map_err(|_| ErrorCode::ConstraintError)?;
        entry
            .epoch_keys
            .push(key0)
            .map_err(|_| Error::from(ErrorCode::ConstraintError))?;

        if has_epoch_key_1 {
            let epoch_key_1_val = epoch_key_1.as_opt_ref().unwrap();
            let &epoch_start_time_1_val = epoch_start_time_1.as_opt_ref().unwrap();

            // Validate key length
            if epoch_key_1_val.0.len() != AEAD_CANON_KEY_LEN {
                return Err(ErrorCode::ConstraintError.into());
            }

            // Validate time1 > time0
            if epoch_start_time_1_val <= epoch_start_time_0_val {
                return Err(ErrorCode::InvalidCommand.into());
            }

            let mut key1 = GroupEpochKeyEntry {
                epoch_key: Default::default(),
                epoch_start_time: epoch_start_time_1_val,
            };
            key1.epoch_key
                .try_load_from_slice(epoch_key_1_val.0)
                .map_err(|_| ErrorCode::ConstraintError)?;
            entry
                .epoch_keys
                .push(key1)
                .map_err(|_| Error::from(ErrorCode::ConstraintError))?;

            // Check epoch key 2
            let has_epoch_key_2 = epoch_key_2.as_opt_ref().is_some();
            let has_epoch_start_time_2 = epoch_start_time_2.as_opt_ref().is_some();

            if has_epoch_key_2 != has_epoch_start_time_2 {
                return Err(ErrorCode::InvalidCommand.into());
            }

            if has_epoch_key_2 {
                let epoch_key_2_val = epoch_key_2.as_opt_ref().unwrap();
                let &epoch_start_time_2_val = epoch_start_time_2.as_opt_ref().unwrap();

                // Validate key length
                if epoch_key_2_val.0.len() != AEAD_CANON_KEY_LEN {
                    return Err(ErrorCode::ConstraintError.into());
                }

                // Validate time2 > time1
                if epoch_start_time_2_val <= epoch_start_time_1_val {
                    return Err(ErrorCode::InvalidCommand.into());
                }

                let mut key2 = GroupEpochKeyEntry {
                    epoch_key: Default::default(),
                    epoch_start_time: epoch_start_time_2_val,
                };
                key2.epoch_key
                    .try_load_from_slice(epoch_key_2_val.0)
                    .map_err(|_| ErrorCode::ConstraintError)?;
                entry
                    .epoch_keys
                    .push(key2)
                    .map_err(|_| Error::from(ErrorCode::ConstraintError))?;
            }
        } else {
            // If key1 not present, key2 must not be present either
            let has_epoch_key_2 = epoch_key_2.as_opt_ref().is_some();
            let has_epoch_start_time_2 = epoch_start_time_2.as_opt_ref().is_some();

            if has_epoch_key_2 || has_epoch_start_time_2 {
                return Err(ErrorCode::InvalidCommand.into());
            }
        }

        let mut persist = FabricPersist::new(ctx.kv());

        ctx.transaction_id().with_state(self.matter, |state| {
            let fabric = state.fabrics.fabric_mut(fab_idx)?;

            if group_key_set_id == 0 {
                // The IPK: replace the fabric's IPK epoch keys. The keys were
                // validated above; `set_ipk_epoch_keys` checks them again and
                // leaves the fabric unchanged on error
                let mut keys =
                    heapless::Vec::<(CanonAeadKeyRef<'_>, u64), GROUP_MAX_EPOCH_KEYS>::new();
                for key in &entry.epoch_keys {
                    keys.push((key.epoch_key.reference(), key.epoch_start_time))
                        .map_err(|_| ErrorCode::ConstraintError)?;
                }

                fabric.set_ipk_epoch_keys(ctx.crypto(), &keys)?;
            } else {
                fabric.groups_mut().key_set_add(entry)?;
            }

            // NOTE: Not sure this is a spec-compliant behavor:
            // If the failsafe is armed for our fabric, we'll NOT persist the group key changes until commissioning is complete.
            // And we'll LOSE those changes if the failsafe times out before commissioning completes.
            if !state.failsafe.is_armed_for(fab_idx.get()) {
                persist.store(fabric)?;
            }

            // The IPK is not a multicast group key
            if group_key_set_id != 0 {
                self.matter.transport().notify_groups_changed();
            }

            Ok(())
        })?;

        ctx.notify_own_cluster_changed();

        persist.run()
    }

    fn handle_key_set_read<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        request: KeySetReadRequest<'_>,
        response: KeySetReadResponseBuilder<P>,
    ) -> Result<P, Error> {
        let fab_idx = Accessor::for_operation(&ctx, self.matter)?.fab_idx()?;
        let group_key_set_id = request.group_key_set_id()?;

        let (group_key_security_policy, epoch_start_times) =
            ctx.transaction_id().with_state(self.matter, |state| {
                let fabric = state.fabrics.fabric(fab_idx)?;

                // KeySet ID 0 is the IPK (Identity Protection Key); per Matter
                // Core spec it is always present once the
                // fabric has been added (`AddNOC`) and is reported here with
                // its epoch keys redacted to null. The IPK isn't kept in the
                // generic `key_sets` list — it lives on the fabric directly.
                // An IPK set by `AddNOC` has no start time and reports 0.
                // Any other ID is looked up in the per-fabric `key_sets` map.
                if group_key_set_id == 0 {
                    let mut epoch_start_times = [None; GROUP_MAX_EPOCH_KEYS];
                    for (start_time, key) in epoch_start_times.iter_mut().zip(fabric.ipks().iter())
                    {
                        *start_time = Some(key.epoch_start_time());
                    }

                    return Ok((GroupKeySecurityPolicyEnum::TrustFirst, epoch_start_times));
                }

                let entry = fabric
                    .groups()
                    .key_set_get(group_key_set_id)
                    .ok_or(ErrorCode::NotFound)?;

                // The policy is stored as its `u8` discriminant; anything else means the
                // persisted key set is corrupted
                let group_key_security_policy = match entry.group_key_security_policy {
                    v if v == GroupKeySecurityPolicyEnum::TrustFirst as u8 => {
                        GroupKeySecurityPolicyEnum::TrustFirst
                    }
                    v if v == GroupKeySecurityPolicyEnum::CacheAndSync as u8 => {
                        GroupKeySecurityPolicyEnum::CacheAndSync
                    }
                    _ => Err(ErrorCode::InvalidState)?,
                };

                let mut epoch_start_times = [None; GROUP_MAX_EPOCH_KEYS];
                for (start_time, key) in epoch_start_times.iter_mut().zip(&entry.epoch_keys) {
                    *start_time = Some(key.epoch_start_time);
                }

                Ok::<_, Error>((group_key_security_policy, epoch_start_times))
            })?;

        // The epoch keys are always null, the start times are preserved.
        // One response for both the IPK and the other key sets, to keep the code small
        let [start_time_0, start_time_1, start_time_2] = epoch_start_times.map(Nullable::new);

        Ok(response
            .group_key_set()?
            .group_key_set_id(group_key_set_id)?
            .group_key_security_policy(group_key_security_policy)?
            .epoch_key_0(Nullable::<Octets<'_>>::none())?
            .epoch_start_time_0(start_time_0)?
            .epoch_key_1(Nullable::<Octets<'_>>::none())?
            .epoch_start_time_1(start_time_1)?
            .epoch_key_2(Nullable::<Octets<'_>>::none())?
            .epoch_start_time_2(start_time_2)?
            // Present only in the Matter 1.6.0 data model, where it is
            // already marked deprecated (`D`); 1.6.1 drops it again.
            // `PerGroupID` is the historical behaviour: the group's ID
            // goes into the multicast address, as
            // `compute_group_multicast_addr` does.
            .group_key_multicast_policy(GroupKeyMulticastPolicyEnum::PerGroupID)?
            .end()?
            .end()?)
    }

    fn handle_key_set_remove(
        &self,
        ctx: impl InvokeContext,
        request: KeySetRemoveRequest<'_>,
    ) -> Result<(), Error> {
        let fab_idx = Accessor::for_operation(&ctx, self.matter)?.fab_idx()?;
        let group_key_set_id = request.group_key_set_id()?;

        // KeySetRemove of ID 0 (IPK) is not allowed
        if group_key_set_id == 0 {
            return Err(ErrorCode::InvalidCommand.into());
        }

        let mut persist = FabricPersist::new(ctx.kv());

        ctx.transaction_id().with_state(self.matter, |state| {
            let fabric = state.fabrics.fabric_mut(fab_idx)?;

            fabric.groups_mut().key_set_remove(group_key_set_id)?;

            // NOTE: Not sure this is a spec-compliant behavor:
            // If the failsafe is armed for our fabric, we'll NOT persist the group key changes until commissioning is complete.
            // And we'll LOSE those changes if the failsafe times out before commissioning completes.
            if !state.failsafe.is_armed_for(fab_idx.get()) {
                persist.store(fabric)?;
            }

            self.matter.transport().notify_groups_changed();

            Ok(())
        })?;

        ctx.notify_own_cluster_changed();

        persist.run()
    }

    fn handle_key_set_read_all_indices<P: TLVBuilderParent>(
        &self,
        ctx: impl InvokeContext,
        response: KeySetReadAllIndicesResponseBuilder<P>,
    ) -> Result<P, Error> {
        let fab_idx = Accessor::for_operation(&ctx, self.matter)?.fab_idx()?;

        ctx.transaction_id().with_state(self.matter, |state| {
            let fabric = state.fabrics.fabric(fab_idx)?;

            // Always include IPK (0) plus all stored key set IDs
            let mut ids = response.group_key_set_i_ds()?;
            ids = ids.push(&0u16)?;

            for entry in fabric.groups().key_set_iter() {
                ids = ids.push(&entry.group_key_set_id)?;
            }

            Ok(ids.end()?.end()?)
        })
    }
}
