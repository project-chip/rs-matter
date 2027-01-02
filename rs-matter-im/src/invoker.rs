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

//! The Interaction-Model engine's per-item handler invoker.
//!
//! [`HandlerInvoker`] drives a single attribute read/write or command invoke
//! against the cluster handlers: it builds the handler-facing context and reply
//! (the `*Instance` realizations in `im::context` and `dm`), calls the handler, and encodes
//! the wire-format outcome (`AttrResp`/`CmdResp`/status), handling the rewind on an
//! error and subscription change-notification. Driven by the responders in
//! [`crate::im`].
//!
//! Two errors of a handler have no status, and are returned to the responder:
//! - `TlvNoSpace` when reading: the responder sends what it has, and calls the handler again
//! - `NoTransaction`: the session of the request is gone, so there is nobody to answer,
//!   and the responder ends the request
//!
//! `TlvNoSpace` is also returned when not even the status of a path fits.

use crate::context::{InvokeContextInstance, ReadContextInstance, WriteContextInstance};
use crate::dm::{
    AsyncHandler, AttrDetails, CmdDetails, DmError, DmErrorCode, HandlerContext,
    InvokeReplyInstance, ReadReplyInstance,
};
use crate::encoding::{AttrResp, AttrStatus, CmdResp, CmdStatus, ImStatusCode, ImStatusErrorCode};
use crate::tlv::{TLVElement, TLVWrite, TagType, TlvError, ToTLV};
use crate::transport::exchange::Exchange;
use crate::utils::storage::WriteBuf;

pub struct HandlerInvoker<'a, 'b, C> {
    exchange: &'b mut Exchange<'a>,
    context: C,
}

impl<'a, 'b, C> HandlerInvoker<'a, 'b, C>
where
    C: HandlerContext,
{
    pub const fn new(exchange: &'b mut Exchange<'a>, context: C) -> Self {
        Self { exchange, context }
    }

    pub fn exchange(&mut self) -> &mut Exchange<'a> {
        self.exchange
    }

    pub async fn process_read(
        &mut self,
        item: &Result<AttrDetails, AttrStatus>,
        tw: &mut WriteBuf<'_>,
    ) -> Result<(), DmError> {
        let tail = tw.get_tail();

        let result = self.do_process_read(item, &mut *tw).await;

        if result.is_err() {
            // If there was an error, rewind to the tail so we don't write any data.
            tw.rewind_to(tail);
        }

        result
    }

    async fn do_process_read(
        &mut self,
        item: &Result<AttrDetails, AttrStatus>,
        tw: &mut WriteBuf<'_>,
    ) -> Result<(), DmError> {
        let result = match item {
            Ok(attr) => {
                let pos = tw.get_tail();

                let result = self.read(attr, &mut *tw).await;

                match result {
                    Ok(()) => None,
                    Err(err) => {
                        let status = path_status(Operation::Read, err)?;

                        tw.rewind_to(pos);

                        attr.status(status.into())
                    }
                }
            }
            Err(status) => {
                debug!("Attribute read answered with {:?}", status);
                Some(status.clone())
            }
        };

        if let Some(status) = result {
            AttrResp::Status(status).to_tlv(&TagType::Anonymous, tw)?;
        }

        Ok(())
    }

    /// Read one item of an array attribute.
    ///
    /// Returns `Err` when there is nothing more to read, without having written anything: `Err(None)`
    /// past the end of the array, and `Err(Some(_))` with the status of the attribute if it failed.
    pub(crate) async fn process_read_item(
        &mut self,
        item: &AttrDetails,
        tw: &mut WriteBuf<'_>,
    ) -> Result<Result<(), Option<ImStatusErrorCode>>, DmError> {
        let tail = tw.get_tail();

        let Err(err) = self.read(item, &mut *tw).await else {
            return Ok(Ok(()));
        };

        tw.rewind_to(tail);

        // This is how a handler says that the index is past the end
        if err.code() == DmErrorCode::Status(ImStatusErrorCode::ConstraintError) {
            return Ok(Err(None));
        }

        path_status(Operation::Read, err).map(|status| Err(Some(status)))
    }

    /// Write the status of an attribute instead of its data.
    pub(crate) fn write_status(
        attr: &AttrDetails,
        status: ImStatusErrorCode,
        tw: &mut WriteBuf<'_>,
    ) -> Result<(), TlvError> {
        let tail = tw.get_tail();

        let result = attr.status(status.into()).map_or(Ok(()), |status| {
            AttrResp::Status(status).to_tlv(&TagType::Anonymous, &mut *tw)
        });

        if result.is_err() {
            tw.rewind_to(tail);
        }

        result
    }

    pub async fn read(&mut self, attr: &AttrDetails, tw: &mut WriteBuf<'_>) -> Result<(), DmError> {
        self.context
            .handler()
            .read(
                ReadContextInstance::new(self.exchange.transaction_id(), &self.context, attr),
                ReadReplyInstance::new(attr, tw),
            )
            .await
    }

    pub async fn process_write(
        &mut self,
        item: &Result<(AttrDetails, TLVElement<'_>), AttrStatus>,
        tw: &mut WriteBuf<'_>,
    ) -> Result<(), DmError> {
        let tail = tw.get_tail();

        let result = self.do_process_write(item, &mut *tw).await;

        if result.is_err() {
            // If there was an error, rewind to the tail so we don't write any data.
            tw.rewind_to(tail);
        }

        result
    }

    async fn do_process_write(
        &mut self,
        item: &Result<(AttrDetails, TLVElement<'_>), AttrStatus>,
        tw: &mut WriteBuf<'_>,
    ) -> Result<(), DmError> {
        let result = match item {
            Ok((attr, data)) => {
                let result = self.write(attr, data).await;

                match result {
                    Ok(()) => {
                        // A write that was accepted by the cluster handler
                        // counts as an attribute change for subscription
                        // reporting purposes. Notify generically here so that
                        // cluster handlers do not each need to call
                        // `notify_attr_changed` from every attribute setter.
                        self.context.notify_attr_changed(
                            attr.endpoint_id,
                            attr.cluster_id,
                            attr.attr_id,
                        );
                        attr.status(ImStatusCode::Success)
                    }
                    Err(err) => attr.status(path_status(Operation::Write, err)?.into()),
                }
            }
            Err(status) => {
                debug!("Attribute write answered with {:?}", status);
                Some(status.clone())
            }
        };

        if let Some(status) = result {
            status.to_tlv(&TagType::Anonymous, tw)?;
        }

        Ok(())
    }

    pub async fn write(
        &mut self,
        attr: &AttrDetails,
        data: &TLVElement<'_>,
    ) -> Result<(), DmError> {
        self.context
            .handler()
            .write(WriteContextInstance::new(
                self.exchange.transaction_id(),
                &self.context,
                attr,
                data,
            ))
            .await
    }

    /// Process one expanded invoke item.
    ///
    /// Returns whether the item was successfully invoked on its handler
    /// (used by the Groupcast testing mode to report group-invoke outcomes).
    pub async fn process_invoke(
        &mut self,
        item: &Result<(CmdDetails, TLVElement<'_>), CmdStatus>,
        tw: &mut WriteBuf<'_>,
    ) -> Result<bool, DmError> {
        let tail = tw.get_tail();

        let result = self.do_process_invoke(item, &mut *tw).await;

        if result.is_err() {
            // If there was an error, rewind to the tail so we don't write any data.
            tw.rewind_to(tail);
        }

        result
    }

    async fn do_process_invoke(
        &mut self,
        item: &Result<(CmdDetails, TLVElement<'_>), CmdStatus>,
        tw: &mut WriteBuf<'_>,
    ) -> Result<bool, DmError> {
        let (result, invoked) = match item {
            Ok((cmd, data)) => {
                let pos = tw.get_tail();

                let result = self.invoke(cmd, data, &mut *tw).await;

                match result {
                    Ok(()) => {
                        if pos == tw.get_tail() {
                            (cmd.status(ImStatusCode::Success), true)
                        } else {
                            (None, true)
                        }
                    }
                    Err(err) => {
                        let status = path_status(Operation::Invoke, err)?;

                        tw.rewind_to(pos);

                        (cmd.status(status.into()), false)
                    }
                }
            }
            Err(status) => {
                debug!("Command answered with {:?}", status);
                (Some(status.clone()), false)
            }
        };

        if let Some(status) = result {
            CmdResp::Status(status).to_tlv(&TagType::Anonymous, tw)?;
        }

        Ok(invoked)
    }

    pub async fn invoke(
        &mut self,
        cmd: &CmdDetails,
        data: &TLVElement<'_>,
        tw: &mut WriteBuf<'_>,
    ) -> Result<(), DmError> {
        self.context
            .handler()
            .invoke(
                InvokeContextInstance::new(
                    self.exchange.transaction_id(),
                    &self.context,
                    cmd,
                    data,
                ),
                InvokeReplyInstance::new(cmd, tw),
            )
            .await
    }
}

/// What a handler was called for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum Operation {
    Read,
    Write,
    Invoke,
}

/// Log the error of a path, and return the status that answers it, or the error itself if it has no
/// status. See the module docs.
///
/// Only `FAILURE` is a warning: it says that the node could not tell more. Any other
/// status is an ordinary answer.
fn path_status(op: Operation, err: DmError) -> Result<ImStatusErrorCode, DmError> {
    let status = match (err.code(), op) {
        (DmErrorCode::Status(status), _) => status,
        (DmErrorCode::NoTransaction, _) | (DmErrorCode::TlvNoSpace, Operation::Read) => {
            return Err(err);
        }
        // A TLV error is about the data of the peer, except when reading, or when it is the
        // response that does not fit
        (_, Operation::Read) | (DmErrorCode::TlvNoSpace, _) => ImStatusErrorCode::Failure,
        (_, Operation::Write)
        | (DmErrorCode::TlvInvalidValue | DmErrorCode::TlvCapacityExceeded, Operation::Invoke) => {
            ImStatusErrorCode::ConstraintError
        }
        (_, Operation::Invoke) => ImStatusErrorCode::InvalidCommand,
    };

    if matches!(status, ImStatusErrorCode::Failure) {
        warn!("{:?} failed: {:?}", op, err);
    } else {
        debug!("{:?} failed: {:?}", op, err);
    }

    Ok(status)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn statuses_of_a_path() {
        use DmErrorCode::*;
        use ImStatusErrorCode::{Busy, ConstraintError, Failure, InvalidCommand};

        // The status of each code when reading, writing and invoking
        for (code, read, write, invoke) in [
            (
                TlvMalformed,
                Ok(Failure),
                Ok(ConstraintError),
                Ok(InvalidCommand),
            ),
            (
                TlvTypeMismatch,
                Ok(Failure),
                Ok(ConstraintError),
                Ok(InvalidCommand),
            ),
            (
                TlvNotFound,
                Ok(Failure),
                Ok(ConstraintError),
                Ok(InvalidCommand),
            ),
            (
                TlvUnexpectedNull,
                Ok(Failure),
                Ok(ConstraintError),
                Ok(InvalidCommand),
            ),
            (
                TlvInvalidValue,
                Ok(Failure),
                Ok(ConstraintError),
                Ok(ConstraintError),
            ),
            (
                TlvCapacityExceeded,
                Ok(Failure),
                Ok(ConstraintError),
                Ok(ConstraintError),
            ),
            (TlvNoSpace, Err(TlvNoSpace), Ok(Failure), Ok(Failure)),
            (Status(Busy), Ok(Busy), Ok(Busy), Ok(Busy)),
            (
                NoTransaction,
                Err(NoTransaction),
                Err(NoTransaction),
                Err(NoTransaction),
            ),
        ] {
            for (op, expected) in [
                (Operation::Read, read),
                (Operation::Write, write),
                (Operation::Invoke, invoke),
            ] {
                assert_eq!(
                    path_status(op, code.into()).map_err(|err| err.code()),
                    expected,
                    "{:?} {:?}",
                    op,
                    code
                );
            }
        }
    }
}
