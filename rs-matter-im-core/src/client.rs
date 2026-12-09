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

//! The client side of a single Interaction Model transaction.
//!
//! The generated cluster clients (`<Cluster>Client`) are written against the
//! traits in this module rather than against a concrete exchange type, so that
//! they do not depend on the transport.

use core::future::Future;

use crate::error::Error;
use crate::tlv::{FromTLV, TLVBuilderParent, TLVElement};
use crate::utils::sync::MaybeSend;

use super::{
    AttrResp, CmdResp, ImError, ImErrorCode, InvReqBuilder, InvokeResp, ReadReqBuilder,
    ReportDataResp, SubscribeReqBuilder, WriteReqBuilder, WriteResp,
};

/// The client side of a single Interaction Model transaction with a peer: one
/// Read, Write, Invoke or Subscribe request, and the response to it.
///
/// Each method consumes `self`, as one exchange carries one transaction. A further
/// transaction needs a new exchange.
///
/// There are two flavours of methods:
/// - `*_with` takes a `build` closure that writes the request. The closure may be
///   called more than once, when the request has to be sent again, and must write
///   the same request every time. The first chunk of the response is returned.
/// - `*_sender` returns a sender for the caller to drive manually. The API of the
///   senders is on their concrete types, so these methods are for callers that know
///   the implementor of this trait.
///
/// The generated per-cluster `<Cluster>Client` traits build on this trait, and add
/// single-shot methods for the commands and the attributes of the cluster.
///
/// The `build` closures return the legacy `Error` for now: they fill the requests
/// with the builders that `codegen` generates for the cluster structs, which still
/// return it.
pub trait ImClient: Sized {
    /// The error of the transaction: a failure of the exchange, or of the request
    /// or the response.
    type Error: From<ImError>;
    /// The sender of a Read request, which is also the parent of its builder.
    type ReadSender: TLVBuilderParent;
    /// The sender of a Write request, which is also the parent of its builder.
    type WriteSender: TLVBuilderParent;
    /// The sender of an Invoke request, which is also the parent of its builder.
    type InvokeSender: TLVBuilderParent;
    /// The sender of a Subscribe request, which is also the parent of its builder.
    type SubscribeSender: TLVBuilderParent;
    /// A chunk of the response to a Read request.
    type ReadChunk: ImReadChunk<Error = Self::Error>;
    /// The response to a Write request.
    type WriteHandle: ImWriteHandle<Error = Self::Error>;
    /// A chunk of the response to an Invoke request.
    type InvokeChunk: ImInvokeChunk<Error = Self::Error>;
    /// A chunk of the priming reports of a subscription.
    type SubscribeChunk;

    /// Send a Read request and return the first chunk of the response.
    fn read_with<B>(
        self,
        build: B,
    ) -> impl Future<Output = Result<Self::ReadChunk, Self::Error>> + MaybeSend
    where
        B: FnMut(ReadReqBuilder<Self::ReadSender>) -> Result<Self::ReadSender, Error> + MaybeSend;

    /// Return a sender for driving a Read request manually.
    fn read_sender(self)
        -> impl Future<Output = Result<Self::ReadSender, Self::Error>> + MaybeSend;

    /// Send a Write request and return the response.
    ///
    /// If `timed_timeout_ms` is `Some`, the request is preceded by a Timed
    /// Request with that timeout.
    fn write_with<B>(
        self,
        timed_timeout_ms: Option<u16>,
        build: B,
    ) -> impl Future<Output = Result<Self::WriteHandle, Self::Error>> + MaybeSend
    where
        B: FnMut(WriteReqBuilder<Self::WriteSender>) -> Result<Self::WriteSender, Error>
            + MaybeSend;

    /// Return a sender for driving a Write request manually.
    ///
    /// If `timed_timeout_ms` is `Some`, a Timed Request with that timeout is sent first.
    fn write_sender(
        self,
        timed_timeout_ms: Option<u16>,
    ) -> impl Future<Output = Result<Self::WriteSender, Self::Error>> + MaybeSend;

    /// Send an Invoke request and return the first chunk of the response.
    ///
    /// If `timed_timeout_ms` is `Some`, the request is preceded by a Timed
    /// Request with that timeout.
    fn invoke_with<B>(
        self,
        timed_timeout_ms: Option<u16>,
        build: B,
    ) -> impl Future<Output = Result<Self::InvokeChunk, Self::Error>> + MaybeSend
    where
        B: FnMut(InvReqBuilder<Self::InvokeSender>) -> Result<Self::InvokeSender, Error>
            + MaybeSend;

    /// Return a sender for driving an Invoke request manually.
    ///
    /// If `timed_timeout_ms` is `Some`, a Timed Request with that timeout is sent first.
    fn invoke_sender(
        self,
        timed_timeout_ms: Option<u16>,
    ) -> impl Future<Output = Result<Self::InvokeSender, Self::Error>> + MaybeSend;

    /// Send a Subscribe request and return the first chunk of the priming reports.
    ///
    /// This covers the establishment of the subscription only. The reports after
    /// it arrive from the peer on new exchanges.
    fn subscribe_with<B>(
        self,
        build: B,
    ) -> impl Future<Output = Result<Self::SubscribeChunk, Self::Error>> + MaybeSend
    where
        B: FnMut(
                SubscribeReqBuilder<Self::SubscribeSender>,
            ) -> Result<Self::SubscribeSender, Error>
            + MaybeSend;

    /// Return a sender for driving a Subscribe request manually.
    fn subscribe_sender(
        self,
    ) -> impl Future<Output = Result<Self::SubscribeSender, Self::Error>> + MaybeSend;
}

/// A chunk of the response to a Read request.
pub trait ImReadChunk: Sized {
    /// The error of the transaction, see [`ImClient::Error`].
    type Error: From<ImError>;

    /// The response carried by this chunk.
    fn response(&self) -> Result<ReportDataResp<'_>, Self::Error>;

    /// Acknowledge this chunk and return the next one, or `None` if this was
    /// the last one.
    fn complete(self) -> impl Future<Output = Result<Option<Self>, Self::Error>> + MaybeSend;
}

/// A chunk of the response to an Invoke request.
pub trait ImInvokeChunk: Sized {
    /// The error of the transaction, see [`ImClient::Error`].
    type Error: From<ImError>;

    /// The response carried by this chunk, or `None` if the peer replied with
    /// a status only.
    fn response(&self) -> Result<Option<InvokeResp<'_>>, Self::Error>;

    /// Acknowledge this chunk and return the next one, or `None` if this was
    /// the last one.
    fn complete(self) -> impl Future<Output = Result<Option<Self>, Self::Error>> + MaybeSend;
}

/// The response to a Write request.
pub trait ImWriteHandle {
    /// The error of the transaction, see [`ImClient::Error`].
    type Error: From<ImError>;

    /// The response.
    fn response(&self) -> Result<WriteResp<'_>, Self::Error>;
}

/// Send a Read request for a single attribute and return its value.
///
/// If the peer replies with an error, or the value cannot be decoded, the error is
/// returned without consuming the rest of the response.
pub async fn read_attr<T, B, V>(tx: T, build: B) -> Result<V, T::Error>
where
    T: ImClient,
    B: FnMut(ReadReqBuilder<T::ReadSender>) -> Result<T::ReadSender, Error> + MaybeSend,
    V: for<'a> FromTLV<'a>,
{
    let mut chunk = tx.read_with(build).await?;

    // A closure, not `ImError::from`, so that the error records this place
    // rather than one inside `map_err`
    let value =
        V::from_tlv(&attr_data(chunk.response()?)??).map_err(|err| -> ImError { err.into() })?;

    while let Some(next) = chunk.complete().await? {
        chunk = next;
    }

    Ok(value)
}

/// Send a Read request for a single attribute, and call `f` with the data of the attribute
/// while the response is still available.
///
/// `f` also gets the error if the peer replied with an error for the attribute.
pub async fn read_attr_with<T, B, F, R>(tx: T, build: B, f: F) -> Result<R, T::Error>
where
    T: ImClient,
    B: FnMut(ReadReqBuilder<T::ReadSender>) -> Result<T::ReadSender, Error> + MaybeSend,
    F: for<'a> FnOnce(Result<TLVElement<'a>, ImError>) -> R,
{
    let mut chunk = tx.read_with(build).await?;

    let out = f(attr_data(chunk.response()?)?);

    while let Some(next) = chunk.complete().await? {
        chunk = next;
    }

    Ok(out)
}

/// Send a Write request and return an error if the peer failed any of the writes.
pub async fn write_attr<T, B>(
    tx: T,
    timed_timeout_ms: Option<u16>,
    build: B,
) -> Result<(), T::Error>
where
    T: ImClient,
    B: FnMut(WriteReqBuilder<T::WriteSender>) -> Result<T::WriteSender, Error> + MaybeSend,
{
    let handle = tx.write_with(timed_timeout_ms, build).await?;

    for status in handle.response()?.write_responses.iter() {
        // Closures, not `ImError::from`, so that the errors record this place
        // rather than one inside `map_err`
        let status = status
            .map_err(|err| -> ImError { err.into() })?
            .status
            .status;

        status
            .result()
            .map_err(|status| -> ImError { status.into() })?;
    }

    Ok(())
}

/// Send an Invoke request for a command without a response, and return an error if the
/// peer failed the command.
///
/// The response is acknowledged in either case.
pub async fn invoke_cmd<T, B>(
    tx: T,
    timed_timeout_ms: Option<u16>,
    build: B,
) -> Result<(), T::Error>
where
    T: ImClient,
    B: FnMut(InvReqBuilder<T::InvokeSender>) -> Result<T::InvokeSender, Error> + MaybeSend,
{
    let chunk = tx.invoke_with(timed_timeout_ms, build).await?;

    let status = match chunk.response() {
        Ok(Some(resp)) => invoke_status(&resp).map_err(|err| err.into()),
        // A `StatusResponse(Success)` in place of an `InvokeResponse` means the command succeeded
        Ok(None) => Ok(()),
        Err(err) => Err(err),
    };
    let completed = complete_invoke(chunk).await;

    status.and(completed)
}

/// Acknowledge the provided chunk and all the chunks following it.
pub async fn complete_invoke<C: ImInvokeChunk>(mut chunk: C) -> Result<(), C::Error> {
    while let Some(next) = chunk.complete().await? {
        chunk = next;
    }

    Ok(())
}

/// Return the data of the single attribute in a response to a Read request.
///
/// The outer error is for a malformed response, the inner one is for the peer
/// replying with an error for the attribute.
fn attr_data(resp: ReportDataResp<'_>) -> Result<Result<TLVElement<'_>, ImError>, ImError> {
    let attr_resp = resp
        .attr_reports
        .as_ref()
        .ok_or(ImErrorCode::InvalidResponse)?
        .iter()
        .next()
        .ok_or(ImErrorCode::InvalidResponse)??;

    Ok(match attr_resp {
        AttrResp::Data(data) => Ok(data.data),
        AttrResp::Status(status) => Err(ImError::for_status(status.status.status)),
    })
}

/// Return the status of the single command without a response in a response to an
/// Invoke request.
fn invoke_status(resp: &InvokeResp<'_>) -> Result<(), ImError> {
    let cmd_resp = resp
        .invoke_responses
        .as_ref()
        .ok_or(ImErrorCode::InvalidResponse)?
        .iter()
        .next()
        .ok_or(ImErrorCode::InvalidResponse)??;

    match cmd_resp {
        CmdResp::Status(status) => status
            .status
            .status
            .result()
            .map_err(|status| status.into()),
        // Data for a command that has none still means the peer ran it
        CmdResp::Cmd(_) => Ok(()),
    }
}

/// Return the response of the single command in a response to an Invoke request.
///
/// For the generated response handles: an Invoke request with a single command is
/// never chunked, so its response is the first and only entry.
pub fn cmd_response<'a, R: FromTLV<'a>>(resp: Option<InvokeResp<'a>>) -> Result<R, ImError> {
    let cmd_resp = resp
        .ok_or(ImErrorCode::InvalidResponse)?
        .invoke_responses
        .ok_or(ImErrorCode::InvalidResponse)?
        .iter()
        .next()
        .ok_or(ImErrorCode::InvalidResponse)??;

    match cmd_resp {
        CmdResp::Cmd(data) => Ok(R::from_tlv(&data.data)?),
        CmdResp::Status(status) => Err(ImError::for_status(status.status.status)),
    }
}
