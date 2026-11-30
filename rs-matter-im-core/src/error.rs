/*
 *
 *    Copyright (c) 2026 Project CHIP Authors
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

//! The errors of `rs-matter-im-core`, and the bridge to the legacy `Error`.

use crate::IMStatusCode;

// TODO: The legacy error, re-exported so that the modules of this crate can keep
// naming it as `crate::error::Error` until each is converted. Remove once nothing
// outside of the bridge below uses it.
pub(crate) use rs_matter_utils::error::{Error, ErrorCode};

impl From<ErrorCode> for IMStatusCode {
    fn from(e: ErrorCode) -> Self {
        match e {
            ErrorCode::NodeNotFound => IMStatusCode::UnsupportedNode,
            ErrorCode::EndpointNotFound => IMStatusCode::UnsupportedEndpoint,
            ErrorCode::ClusterNotFound => IMStatusCode::UnsupportedCluster,
            ErrorCode::AttributeNotFound => IMStatusCode::UnsupportedAttribute,
            ErrorCode::CommandNotFound => IMStatusCode::UnsupportedCommand,
            ErrorCode::EventNotFound => IMStatusCode::UnsupportedEvent,
            ErrorCode::InvalidAction => IMStatusCode::InvalidAction,
            ErrorCode::InvalidCommand => IMStatusCode::InvalidCommand,
            ErrorCode::InvalidDataType => IMStatusCode::InvalidDataType,
            ErrorCode::UnsupportedAccess => IMStatusCode::UnsupportedAccess,
            ErrorCode::Busy => IMStatusCode::Busy,
            ErrorCode::DataVersionMismatch => IMStatusCode::DataVersionMismatch,
            ErrorCode::ResourceExhausted | ErrorCode::NoMemory => IMStatusCode::ResourceExhausted,
            ErrorCode::FailSafeRequired => IMStatusCode::FailSafeRequired,
            ErrorCode::NeedsTimedInteraction => IMStatusCode::NeedsTimedInteraction,
            ErrorCode::ConstraintError | ErrorCode::TLVUnexpectedNull => {
                IMStatusCode::ConstraintError
            }
            ErrorCode::DynamicConstraintError => IMStatusCode::DynamicConstraintError,
            ErrorCode::NotFound => IMStatusCode::NotFound,
            ErrorCode::AlreadyExists => IMStatusCode::AlreadyExists,
            ErrorCode::InvalidTransportType => IMStatusCode::InvalidTransportType,
            ErrorCode::InvalidInState => IMStatusCode::InvalidInState,
            ErrorCode::Failure => IMStatusCode::Failure,
            _ => IMStatusCode::Failure,
        }
    }
}

impl From<Error> for IMStatusCode {
    fn from(value: Error) -> Self {
        Self::from(value.code())
    }
}

impl IMStatusCode {
    /// Convert a non-success IM status code to an `ErrorCode`.
    ///
    /// Returns `None` for `Success`, since success is not an error.
    pub fn to_error_code(self) -> Option<ErrorCode> {
        match self {
            Self::Success => None,
            Self::UnsupportedAccess => Some(ErrorCode::UnsupportedAccess),
            Self::InvalidAction => Some(ErrorCode::InvalidAction),
            Self::UnsupportedCommand => Some(ErrorCode::CommandNotFound),
            Self::InvalidCommand => Some(ErrorCode::InvalidCommand),
            Self::UnsupportedAttribute => Some(ErrorCode::AttributeNotFound),
            Self::ConstraintError => Some(ErrorCode::ConstraintError),
            Self::DynamicConstraintError => Some(ErrorCode::DynamicConstraintError),
            Self::ResourceExhausted => Some(ErrorCode::ResourceExhausted),
            Self::NotFound => Some(ErrorCode::NotFound),
            Self::InvalidDataType => Some(ErrorCode::InvalidDataType),
            Self::DataVersionMismatch => Some(ErrorCode::DataVersionMismatch),
            Self::Busy => Some(ErrorCode::Busy),
            Self::UnsupportedNode => Some(ErrorCode::NodeNotFound),
            Self::UnsupportedEndpoint => Some(ErrorCode::EndpointNotFound),
            Self::UnsupportedCluster => Some(ErrorCode::ClusterNotFound),
            Self::UnsupportedEvent => Some(ErrorCode::EventNotFound),
            Self::NeedsTimedInteraction => Some(ErrorCode::NeedsTimedInteraction),
            Self::FailSafeRequired => Some(ErrorCode::FailSafeRequired),
            Self::InvalidTransportType => Some(ErrorCode::InvalidTransportType),
            Self::InvalidInState => Some(ErrorCode::InvalidInState),
            _ => Some(ErrorCode::Failure),
        }
    }
}
