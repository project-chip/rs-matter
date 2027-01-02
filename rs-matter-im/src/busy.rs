/*
 *
 *    Copyright (c) 2024-2027 Project CHIP Authors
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

use crate::transport::exchange::Exchange;
use crate::transport::{TransportError, TransportErrorCode};

use super::{send_status, ImStatusErrorCode, OpCode, PROTO_ID_INTERACTION_MODEL};

/// A Interaction Model implementation that is only capable of sending Busy status codes
///
/// Use with e.g.
///
/// ```ignore
/// let matter = Matter::new(...);
///
/// // ...
///
/// let busy_responder = Responder::new("IM Busy Responder", BusyInteractionModel::new(), &matter, 200/*ms*/);
/// busy_responder.run::<10>().await?;
/// ```
///
/// ... to respond with "I'm busy, please try later" or similar status codes to all incoming IM messages, which were
/// not accepted in time by the actual Interaction Model responder, due to all its handlers being occupied with work.
pub struct BusyInteractionModel(());

impl Default for BusyInteractionModel {
    fn default() -> Self {
        Self::new()
    }
}

impl BusyInteractionModel {
    #[inline(always)]
    pub const fn new() -> Self {
        Self(())
    }

    /// Answer a responding exchange, unless it is a group message, which never gets an answer.
    ///
    /// The error returned is the one of the exchange.
    pub async fn handle(&self, mut exchange: Exchange<'_>) -> Result<(), TransportError> {
        let meta = exchange.recv().await?.meta();
        if meta.proto_id != PROTO_ID_INTERACTION_MODEL {
            return Err(TransportErrorCode::InvalidMessage.into());
        }

        if exchange.is_groupcast()? {
            return Ok(());
        }

        let status = match meta.opcode() {
            Ok(
                OpCode::ReadRequest
                | OpCode::WriteRequest
                | OpCode::SubscribeRequest
                | OpCode::InvokeRequest
                | OpCode::TimedRequest,
            ) => ImStatusErrorCode::Busy,
            Ok(OpCode::ReportData) => ImStatusErrorCode::Failure,
            _ => ImStatusErrorCode::InvalidAction,
        };

        send_status(&mut exchange, status.into()).await
    }
}
