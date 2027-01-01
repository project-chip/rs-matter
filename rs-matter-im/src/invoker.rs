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
//! - `TlvNoSpace`: the responder sends what it has, and calls the handler again
//! - `NoTransaction`: the session of the request is gone, so there is nobody to answer,
//!   and the responder ends the request

use crate::context::{InvokeContextInstance, ReadContextInstance, WriteContextInstance};
use crate::dm::{
    AsyncHandler, AttrDetails, CmdDetails, DmError, DmErrorCode, HandlerContext,
    InvokeReplyInstance, ReadReplyInstance,
};
use crate::encoding::{AttrResp, AttrStatus, CmdResp, CmdStatus, ImStatusCode, ImStatusErrorCode};
use crate::error::{Error, ErrorCode};
use crate::tlv::{TLVElement, TLVWrite, TagType, ToTLV};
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
    ) -> Result<(), Error> {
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
    ) -> Result<(), Error> {
        let result = match item {
            Ok(attr) => {
                let pos = tw.get_tail();

                let result = self.read(attr, &mut *tw).await;

                match result {
                    Ok(()) => Ok(None),
                    Err(e) if has_status(&e) => {
                        let status = path_status("Reading an attribute", &e);

                        tw.rewind_to(pos);

                        Ok(attr.status(status.into()))
                    }
                    Err(e) => Err(e.into()),
                }
            }
            Err(status) => {
                debug!("Attribute read answered with {:?}", status);
                Ok(Some(status.clone()))
            }
        };

        match result {
            Ok(Some(status)) => AttrResp::Status(status)
                .to_tlv(&TagType::Anonymous, tw)
                .map_err(Into::into),
            Ok(None) => Ok(()),
            Err(err) => Err(err),
        }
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
    ) -> Result<(), Error> {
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
    ) -> Result<(), Error> {
        let result = match item {
            Ok((attr, data)) => {
                let pos = tw.get_tail();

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
                        Ok(attr.status(ImStatusCode::Success))
                    }
                    Err(err) if has_status(&err) => {
                        let status = path_status("Writing an attribute", &err);

                        tw.rewind_to(pos);

                        Ok(attr.status(status.into()))
                    }
                    Err(err) => Err(err.into()),
                }
            }
            Err(status) => {
                debug!("Attribute write answered with {:?}", status);
                Ok(Some(status.clone()))
            }
        };

        match result {
            Ok(Some(status)) => status.to_tlv(&TagType::Anonymous, tw).map_err(Into::into),
            Ok(None) => Ok(()),
            Err(err) => Err(err),
        }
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
    ) -> Result<bool, Error> {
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
    ) -> Result<bool, Error> {
        let (result, invoked) = match item {
            Ok((cmd, data)) => {
                let pos = tw.get_tail();

                let result = self.invoke(cmd, data, &mut *tw).await;

                match result {
                    Ok(()) => {
                        if pos == tw.get_tail() {
                            (Ok(cmd.status(ImStatusCode::Success)), true)
                        } else {
                            (Ok(None), true)
                        }
                    }
                    Err(err) if has_status(&err) => {
                        let status = path_status("Invoking a command", &err);

                        tw.rewind_to(pos);

                        (Ok(cmd.status(status.into())), false)
                    }
                    Err(err) => (Err(err.into()), false),
                }
            }
            Err(status) => {
                debug!("Command answered with {:?}", status);
                (Ok(Some(status.clone())), false)
            }
        };

        match result {
            Ok(Some(status)) => {
                CmdResp::Status(status).to_tlv(&TagType::Anonymous, tw)?;
                Ok(invoked)
            }
            Ok(None) => Ok(invoked),
            Err(err) => Err(err),
        }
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

/// Whether the error of a path is answered with a status. See the module docs.
fn has_status(err: &DmError) -> bool {
    !matches!(
        err.code(),
        DmErrorCode::TlvNoSpace | DmErrorCode::NoTransaction
    )
}

/// Log the error of a path, and return the status that answers it.
///
/// Only `FAILURE` is a warning: it says that the node could not tell more. Any other
/// status is an ordinary answer.
fn path_status(op: &str, err: &DmError) -> ImStatusErrorCode {
    let status = match err.code() {
        DmErrorCode::Status(status) => status,
        // TODO: Pick the status of a TLV error by where it happened
        code => ErrorCode::from(code).into(),
    };

    if matches!(status, ImStatusErrorCode::Failure) {
        warn!("{} failed: {:?}", op, err);
    } else {
        debug!("{} failed: {:?}", op, err);
    }

    status
}
