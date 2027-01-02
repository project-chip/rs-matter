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

use core::fmt;

use crate::im::{CmdPath, CmdStatus, ImStatusCode, ImStatusErrorCode, Status};

use super::{Access, ClusterId, CmdId, EndptId};

/// A type modeling the command meta-data in the Matter data model.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Command {
    /// The ID of the command
    pub id: CmdId,
    /// The ID of the response command, if any
    pub resp_id: Option<CmdId>,
    /// The access control for the command
    pub access: Access,
}

impl Command {
    /// Creates a new command with the given ID, response command ID, and access control.
    pub const fn new(id: CmdId, resp_id: Option<CmdId>, access: Access) -> Self {
        Self {
            id,
            resp_id,
            access,
        }
    }
}

impl core::fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.id)
    }
}

/// A macro to generate the commands for a cluster.
#[allow(unused_macros)]
#[macro_export]
macro_rules! commands {
    ($($cmd:expr $(,)?)*) => {
        &[
            $($cmd,)*
        ]
    }
}

/// A macro to generate a `TryFrom` implementation for a command enum.
#[allow(unused_macros)]
#[macro_export]
macro_rules! command_enum {
    ($en:ty) => {
        impl core::convert::TryFrom<$crate::CmdId> for $en {
            type Error = $crate::DmError;

            fn try_from(id: $crate::CmdId) -> Result<Self, Self::Error> {
                <$en>::from_repr(id).ok_or_else(|| {
                    $crate::DmErrorCode::Status($crate::ImStatusErrorCode::UnsupportedCommand)
                        .into()
                })
            }
        }
    };
}

/// The `CmdDetails` type captures all necessary information to perform an Attribute Read operation
///
/// This type is built by the Data Model during the expansion of the commands in the `Invoke` IM action
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CmdDetails {
    /// The concrete (expanded) endpoint ID
    pub endpoint_id: EndptId,
    /// The concrete (expanded) cluster ID
    pub cluster_id: ClusterId,
    /// The concrete (expanded) command ID
    pub cmd_id: CmdId,
    /// The fabric index associated with this request
    pub fab_idx: u8,
    /// Whether the original command was a wildcard one
    pub wildcard: bool,
    /// The CommandRef from the originating `CommandDataIB`, if any.
    /// Echoed back in the response so the requester can correlate batched invokes.
    pub command_ref: Option<u16>,
}

impl CmdDetails {
    /// Construct a new `CmdDetails`.
    pub const fn new(
        endpoint_id: EndptId,
        cluster_id: ClusterId,
        cmd_id: CmdId,
        fab_idx: u8,
        wildcard: bool,
        command_ref: Option<u16>,
    ) -> Self {
        Self {
            endpoint_id,
            cluster_id,
            cmd_id,
            fab_idx,
            wildcard,
            command_ref,
        }
    }

    /// Return the path with which this command invocation request
    /// should be replied, for the case where the command generates a simple
    /// status message as opposed to a true command reply.
    pub const fn reply_path(&self) -> CmdPath {
        CmdPath::new(
            Some(self.endpoint_id),
            Some(self.cluster_id),
            Some(self.cmd_id),
        )
    }

    /// Return the reply to this command with the given status, or `None` if the
    /// status is not to be reported.
    pub fn status(&self, status: Status) -> Option<CmdStatus> {
        if self.should_report(status.status) {
            Some(CmdStatus {
                path: self.reply_path(),
                status,
                command_ref: self.command_ref,
            })
        } else {
            None
        }
    }

    const fn should_report(&self, status: ImStatusCode) -> bool {
        !self.wildcard
            || !matches!(
                status,
                ImStatusCode::Error(
                    ImStatusErrorCode::UnsupportedEndpoint
                        | ImStatusErrorCode::UnsupportedCluster
                        | ImStatusErrorCode::UnsupportedAttribute
                        | ImStatusErrorCode::UnsupportedCommand
                        | ImStatusErrorCode::UnsupportedAccess
                        | ImStatusErrorCode::UnsupportedRead
                        | ImStatusErrorCode::UnsupportedWrite
                )
            )
    }
}
