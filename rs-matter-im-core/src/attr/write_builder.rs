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

//! Streaming TLV builders for `WriteRequestMessage` and its sub-structures.
//!
//! Contrast with the snapshot-style `WriteRequestBuilder` in
//! `crate::client`: that one is a plain data struct that holds a
//! pre-built `&[AttrData]` and serialises it via `ToTLV` after the
//! caller has assembled all paths and payloads in some other buffer.
//!
//! The builders in *this* module write **directly** into the outbound
//! `TLVWrite` (typically the exchange's TX `WriteBuf`), field by field,
//! in the same typestate style the codegen emits for cluster structs.
//! No intermediate `Vec` of `AttrData`, no separate buffer for the
//! attribute payload — every byte ends up in the TX buffer exactly
//! once.
//!
//! # Layout
//!
//! Per Matter Core spec `WriteRequestMessage` is an
//! anonymous-tagged struct with four fields:
//!
//! | Tag | Field             | Type                |
//! |-----|-------------------|---------------------|
//! | 0   | SuppressResponse  | bool? (omit = false)|
//! | 1   | TimedRequest      | bool                |
//! | 2   | WriteRequests     | array[AttrData]     |
//! | 3   | MoreChunkedMessages | bool?             |
//!
//! `AttrData` (`AttributeDataIB`) is itself a struct with:
//!
//! | Tag | Field      | Type        |
//! |-----|------------|-------------|
//! | 0   | DataVersion | u32?       |
//! | 1   | Path        | AttrPath   |
//! | 2   | Data        | any TLV    |
//!
//! `AttrPath` (`AttributePathIB`) is a *list* (not a struct, per IM
//! spec) with optional fields at tags 0..5 (tag_compression, node,
//! endpoint, cluster, attr, list_index). For attribute writes the
//! common shape is concrete `(endpoint, cluster, attr)`; the builder
//! below exposes those three as required, leaving the wildcard /
//! list-index variants out of the first-cut surface — they can be
//! added via additional setters when a real use case appears.
//!
//! # Usage
//!
//! Optional fields are **implicitly skipped** — just don't call their
//! setter. `TimedRequest` is mandatory on the wire: skipped, it is written
//! as `false`. Later-field methods are available on earlier states, so a
//! minimal call writes only `TimedRequest(false)` and the `WriteRequests`
//! array:
//!
//! ```ignore
//! exchange.send_with(|_, wb| {
//!     let parent = TLVWriteParent::new("WriteRequest", wb);
//!     WriteReqBuilder::new(parent)?
//!         // SuppressResponse skipped, TimedRequest(false) written:
//!         .write_requests()?
//!             .push()?
//!                 // DataVersion implicitly skipped:
//!                 .path(1, 0x0006 /* OnOff */, 0x4001 /* OnTime */)?
//!                 .data(|w| 60u16.to_tlv(&TLVTag::Context(2), w))?
//!             .end()?
//!         .end()?
//!         // MoreChunkedMessages implicitly skipped:
//!         .end()?;
//!     Ok(Some(OpCode::WriteRequest.into()))
//! }).await
//! ```
//!
//! To include an optional field, just call its setter — that locks
//! out earlier-state alternatives via the typestate, so call order
//! still matches the spec field order:
//!
//! ```ignore
//! WriteReqBuilder::new(parent)?
//!     .timed_request(true)?            // SuppressResponse skipped
//!     .write_requests()?
//!         .push()?
//!             .data_version(42)?       // optimistic-concurrency write
//!             .path(1, 0x001F /* ACL */, 0x0000 /* ACL */)?
//!             .data(|w| acl_value.to_tlv(&TLVTag::Context(2), w))?
//!         .end()?
//!     .end()?
//!     .more_chunks(true)?              // explicit chunked write
//!     .end()?
//! ```

use core::marker::PhantomData;

use crate::tlv::{TLVBuilder, TLVBuilderParent, TLVTag, TLVWrite, TlvError};
use crate::{AttrDataTag, AttrPathTag, WriteReqTag, IM_REVISION};
use crate::{AttrId, ClusterId, EndptId};

/// Streaming builder for a `WriteRequestMessage`. Type-state-tagged
/// so the compiler enforces in-order field writes. Optional fields
/// are **implicitly skipped** by simply not calling their setter —
/// later-field setters are available on all earlier states.
///
/// Field-state values (the state *after* each named field has been
/// written or implicitly skipped):
/// - `0`: nothing written yet
/// - `1`: past `SuppressResponse` (written or skipped)
/// - `2`: past `TimedRequest`
/// - `3`: past `WriteRequests` array (closed)
/// - `4`: past `MoreChunkedMessages`
/// - `5`: past `InteractionModelRevision` (auto-injected at default
///   value [`IM_REVISION`] by `end()` if the optional setter wasn't
///   called)
///
/// In practice almost every call is `WriteReqBuilder::new(p)?
/// .write_requests()? … .end()?` — `SuppressResponse` and
/// `MoreChunkedMessages` default to absent (= false on the wire),
/// `TimedRequest` to `false`; a timed write sets it to `true`.
pub struct WriteReqBuilder<P, const F: usize = 0> {
    p: P,
}

impl<P> WriteReqBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    /// Begin a new `WriteRequestMessage` — opens a struct at the
    /// given tag on the parent's writer. For top-level use (the
    /// usual case) pass `&TLVTag::Anonymous`.
    pub fn new(mut p: P, tag: &TLVTag) -> Result<Self, TlvError> {
        p.writer().start_struct(tag)?;
        Ok(Self { p })
    }
}

impl<P> TLVBuilder<P> for WriteReqBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    fn new(parent: P, tag: &TLVTag) -> Result<Self, TlvError> {
        Self::new(parent, tag)
    }

    fn unchecked_into_parent(self) -> P {
        self.p
    }
}

// ---------------------------------------------------------------------
// `suppress_response` — settable from state 0; advances to state 1.
// ---------------------------------------------------------------------
impl<P> WriteReqBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    /// Write the optional `SuppressResponse` field. Omit (don't call)
    /// to leave the field absent on the wire.
    pub fn suppress_response(mut self, value: bool) -> Result<WriteReqBuilder<P, 1>, TlvError> {
        self.p
            .writer()
            .bool(&TLVTag::Context(WriteReqTag::SuppressResponse as u8), value)?;
        Ok(WriteReqBuilder { p: self.p })
    }
}

// ---------------------------------------------------------------------
// `timed_request` — settable from state 0 or 1; advances to state 2.
// ---------------------------------------------------------------------
impl<P> WriteReqBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    /// Write the `TimedRequest` field. Calling this from state 0
    /// implicitly skips `SuppressResponse`.
    pub fn timed_request(self, value: bool) -> Result<WriteReqBuilder<P, 2>, TlvError> {
        WriteReqBuilder::<P, 1> { p: self.p }.timed_request(value)
    }
}

impl<P> WriteReqBuilder<P, 1>
where
    P: TLVBuilderParent,
{
    /// Write the `TimedRequest` field: `true` for a write following a
    /// `TimedRequest` action.
    pub fn timed_request(mut self, value: bool) -> Result<WriteReqBuilder<P, 2>, TlvError> {
        self.p
            .writer()
            .bool(&TLVTag::Context(WriteReqTag::TimedRequest as u8), value)?;
        Ok(WriteReqBuilder { p: self.p })
    }
}

// ---------------------------------------------------------------------
// `write_requests` — required; openable from state 0, 1, or 2.
// ---------------------------------------------------------------------
impl<P> WriteReqBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    /// Open the `WriteRequests` array. Calling from state 0 implicitly
    /// skips `SuppressResponse` and writes `TimedRequest(false)`.
    pub fn write_requests(self) -> Result<AttrDataArrayBuilder<WriteReqBuilder<P, 3>>, TlvError> {
        self.timed_request(false)?.write_requests()
    }
}

impl<P> WriteReqBuilder<P, 1>
where
    P: TLVBuilderParent,
{
    /// Open the `WriteRequests` array, implicitly writing
    /// `TimedRequest(false)`.
    pub fn write_requests(self) -> Result<AttrDataArrayBuilder<WriteReqBuilder<P, 3>>, TlvError> {
        self.timed_request(false)?.write_requests()
    }
}

impl<P> WriteReqBuilder<P, 2>
where
    P: TLVBuilderParent,
{
    /// Open the `WriteRequests` array. Each `.push()` on the returned
    /// builder starts one `AttrData` entry; close with `.end()` to
    /// return to the message builder.
    pub fn write_requests(self) -> Result<AttrDataArrayBuilder<WriteReqBuilder<P, 3>>, TlvError> {
        AttrDataArrayBuilder::new(
            WriteReqBuilder { p: self.p },
            &TLVTag::Context(WriteReqTag::WriteRequests as u8),
        )
    }
}

// ---------------------------------------------------------------------
// `more_chunks` — settable from state 3; advances to state 4.
// ---------------------------------------------------------------------
impl<P> WriteReqBuilder<P, 3>
where
    P: TLVBuilderParent,
{
    /// Write the optional `MoreChunkedMessages` field. Omit (don't
    /// call — go straight to `.end()`) for single-chunk writes.
    pub fn more_chunks(mut self, value: bool) -> Result<WriteReqBuilder<P, 4>, TlvError> {
        self.p
            .writer()
            .bool(&TLVTag::Context(WriteReqTag::MoreChunked as u8), value)?;
        Ok(WriteReqBuilder { p: self.p })
    }
}

// ---------------------------------------------------------------------
// `end` — closable from state 3 or 4.
// ---------------------------------------------------------------------
impl<P> WriteReqBuilder<P, 3>
where
    P: TLVBuilderParent,
{
    /// Close the message struct, implicitly skipping
    /// `MoreChunkedMessages`. Returns the parent.
    pub fn end(self) -> Result<P, TlvError> {
        WriteReqBuilder::<P, 4> { p: self.p }.end()
    }
}

impl<P> WriteReqBuilder<P, 3>
where
    P: TLVBuilderParent,
{
    /// Write `InteractionModelRevision`, implicitly skipping
    /// `MoreChunkedMessages`. This is a typestate skip-shim mirroring
    /// the pattern PR #447 established for `SuppressResponse` /
    /// `TimedRequest` on `InvReqBuilder`: callers who don't populate
    /// the optional preceding field can advance straight to setting
    /// (or auto-injecting) `InteractionModelRevision` without an
    /// explicit no-op transition.
    pub fn interaction_model_revision(self, value: u8) -> Result<WriteReqBuilder<P, 5>, TlvError> {
        WriteReqBuilder::<P, 4> { p: self.p }.interaction_model_revision(value)
    }
}

impl<P> WriteReqBuilder<P, 4>
where
    P: TLVBuilderParent,
{
    /// Write the mandatory-on-the-wire `InteractionModelRevision`
    /// field (Matter Core: value is `13` since Matter
    /// 1.3, unchanged in 1.4 and 1.5). Optional at the API level —
    /// omit and `end()` injects [`IM_REVISION`] automatically.
    pub fn interaction_model_revision(
        mut self,
        value: u8,
    ) -> Result<WriteReqBuilder<P, 5>, TlvError> {
        self.p
            .writer()
            .u8(&TLVTag::Context(crate::IM_REVISION_TAG), value)?;
        Ok(WriteReqBuilder { p: self.p })
    }

    /// Close the message struct, auto-injecting
    /// `InteractionModelRevision` at its default value
    /// [`IM_REVISION`]. Returns the parent.
    pub fn end(self) -> Result<P, TlvError> {
        self.interaction_model_revision(IM_REVISION)?.end()
    }
}

impl<P> WriteReqBuilder<P, 5>
where
    P: TLVBuilderParent,
{
    /// Close the message struct and return the parent.
    pub fn end(mut self) -> Result<P, TlvError> {
        self.p.writer().end_container()?;
        Ok(self.p)
    }
}

// Bridge: the `WriteReqBuilder<P, F>` is itself a parent
// for sub-builders (the array of AttrData). Forward `writer()` to the
// inner parent.
impl<P, const F: usize> TLVBuilderParent for WriteReqBuilder<P, F>
where
    P: TLVBuilderParent,
{
    type Write = P::Write;

    fn writer(&mut self) -> &mut Self::Write {
        self.p.writer()
    }
}

impl<P, const F: usize> core::fmt::Debug for WriteReqBuilder<P, F>
where
    P: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}::WriteRequestMessage<{}>", self.p, F)
    }
}

#[cfg(feature = "defmt")]
impl<P, const F: usize> defmt::Format for WriteReqBuilder<P, F>
where
    P: defmt::Format,
{
    fn format(&self, fmt: defmt::Formatter<'_>) {
        defmt::write!(fmt, "{:?}::WriteRequestMessage<{}>", self.p, F);
    }
}

/// Array builder for the `WriteRequests` field. The array is opened
/// in `write_requests()`; this type provides `.push()` (start one
/// entry) and `.end()` (close the array, return to the message
/// builder).
pub struct AttrDataArrayBuilder<P> {
    p: P,
}

impl<P> AttrDataArrayBuilder<P>
where
    P: TLVBuilderParent,
{
    /// Begin a new `AttrData` array — opens an array at the given
    /// tag on the parent's writer. Use the [`TLVBuilder`] trait
    /// constructor for the standard call.
    pub fn new(mut p: P, tag: &TLVTag) -> Result<Self, TlvError> {
        p.writer().start_array(tag)?;
        Ok(Self { p })
    }

    /// Start a new `AttrData` entry. The returned [`AttrDataBuilder`]
    /// terminates with `.end()` which returns this array builder.
    pub fn push(self) -> Result<AttrDataBuilder<Self, 0>, TlvError> {
        // Each AttrData is an anonymous-tagged struct (we're inside an array).
        AttrDataBuilder::new(self, &TLVTag::Anonymous)
    }

    /// Close the array and return the message builder.
    pub fn end(mut self) -> Result<P, TlvError> {
        self.p.writer().end_container()?;
        Ok(self.p)
    }
}

impl<P> TLVBuilder<P> for AttrDataArrayBuilder<P>
where
    P: TLVBuilderParent,
{
    fn new(parent: P, tag: &TLVTag) -> Result<Self, TlvError> {
        Self::new(parent, tag)
    }

    fn unchecked_into_parent(self) -> P {
        self.p
    }
}

impl<P> TLVBuilderParent for AttrDataArrayBuilder<P>
where
    P: TLVBuilderParent,
{
    type Write = P::Write;

    fn writer(&mut self) -> &mut Self::Write {
        self.p.writer()
    }
}

impl<P> core::fmt::Debug for AttrDataArrayBuilder<P>
where
    P: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}[]", self.p)
    }
}

#[cfg(feature = "defmt")]
impl<P> defmt::Format for AttrDataArrayBuilder<P>
where
    P: defmt::Format,
{
    fn format(&self, fmt: defmt::Formatter<'_>) {
        defmt::write!(fmt, "{:?}[]", self.p);
    }
}

/// Streaming builder for a single `AttrData` entry inside the
/// `WriteRequests` array.
///
/// Field-state values:
/// - `0`: nothing written yet
/// - `1`: `DataVersion` decided
/// - `2`: `Path` written
/// - `3`: `Data` written (struct can be closed)
pub struct AttrDataBuilder<P, const F: usize = 0> {
    p: P,
    _f: PhantomData<[(); F]>,
}

impl<P> AttrDataBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    /// Begin a new `AttrData` entry — opens a struct at the given
    /// tag. Use `&TLVTag::Anonymous` when pushed into the
    /// `WriteRequests` array (the typical case).
    pub fn new(mut p: P, tag: &TLVTag) -> Result<Self, TlvError> {
        p.writer().start_struct(tag)?;
        Ok(Self { p, _f: PhantomData })
    }
}

impl<P> TLVBuilder<P> for AttrDataBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    fn new(parent: P, tag: &TLVTag) -> Result<Self, TlvError> {
        Self::new(parent, tag)
    }

    fn unchecked_into_parent(self) -> P {
        self.p
    }
}

// ---------------------------------------------------------------------
// `data_version` — settable from state 0; advances to state 1.
// ---------------------------------------------------------------------
impl<P> AttrDataBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    /// Write the optional `DataVersion` field — used for
    /// optimistic-concurrency writes that should fail on stale data.
    /// Omit (don't call) for unconditional writes; subsequent `path*`
    /// methods are also available on state 0 and implicitly skip
    /// this field.
    pub fn data_version(mut self, value: u32) -> Result<AttrDataBuilder<P, 1>, TlvError> {
        self.p
            .writer()
            .u32(&TLVTag::Context(AttrDataTag::DataVer as u8), value)?;
        Ok(AttrDataBuilder {
            p: self.p,
            _f: PhantomData,
        })
    }
}

// ---------------------------------------------------------------------
// `path` / `path_from` — required; available from state 0 or 1.
// ---------------------------------------------------------------------
impl<P> AttrDataBuilder<P, 0>
where
    P: TLVBuilderParent,
{
    /// Write the concrete `(endpoint, cluster, attribute)` path,
    /// implicitly skipping `DataVersion`.
    pub fn path(
        self,
        endpoint: EndptId,
        cluster: ClusterId,
        attr: AttrId,
    ) -> Result<AttrDataBuilder<P, 2>, TlvError> {
        AttrDataBuilder::<P, 1> {
            p: self.p,
            _f: PhantomData,
        }
        .path(endpoint, cluster, attr)
    }

    /// Write the path from an existing [`crate::AttrPath`],
    /// implicitly skipping `DataVersion`. Used by the
    /// snapshot→streaming bridge in `ImClient::write`.
    pub fn path_from(self, path: &crate::AttrPath) -> Result<AttrDataBuilder<P, 2>, TlvError> {
        AttrDataBuilder::<P, 1> {
            p: self.p,
            _f: PhantomData,
        }
        .path_from(path)
    }
}

impl<P> AttrDataBuilder<P, 1>
where
    P: TLVBuilderParent,
{
    /// Write the concrete `(endpoint, cluster, attribute)` path. This
    /// is the typical shape for attribute writes; wildcards aren't
    /// generally meaningful for writes and aren't exposed here. The
    /// path is encoded as a *list* (per spec `AttributePathIB`).
    pub fn path(
        mut self,
        endpoint: EndptId,
        cluster: ClusterId,
        attr: AttrId,
    ) -> Result<AttrDataBuilder<P, 2>, TlvError> {
        let w = self.p.writer();
        w.start_list(&TLVTag::Context(AttrDataTag::Path as u8))?;
        w.u16(&TLVTag::Context(AttrPathTag::Endpoint as u8), endpoint)?;
        w.u32(&TLVTag::Context(AttrPathTag::Cluster as u8), cluster)?;
        w.u32(&TLVTag::Context(AttrPathTag::Attribute as u8), attr)?;
        w.end_container()?;
        Ok(AttrDataBuilder {
            p: self.p,
            _f: PhantomData,
        })
    }

    /// Write the path from an existing [`crate::AttrPath`]. Used
    /// by the snapshot→streaming bridge in `ImClient::write` so the
    /// pre-built `AttrPath` (which may carry wildcards or
    /// `list_index`) is re-emitted faithfully. New call sites should
    /// prefer [`Self::path`].
    pub fn path_from(mut self, path: &crate::AttrPath) -> Result<AttrDataBuilder<P, 2>, TlvError> {
        use crate::tlv::ToTLV;
        path.to_tlv(&TLVTag::Context(AttrDataTag::Path as u8), self.p.writer())?;
        Ok(AttrDataBuilder {
            p: self.p,
            _f: PhantomData,
        })
    }
}

impl<P> AttrDataBuilder<P, 2>
where
    P: TLVBuilderParent,
{
    /// Write the attribute value into the `Data` slot.
    ///
    /// Per Matter Core spec `AttributeDataIB.Data` is "any
    /// TLV value." The closure receives the parent's `TLVWrite` and
    /// **must** emit exactly one TLV element tagged
    /// `TLVTag::Context(2)` (i.e. `AttrDataTag::Data`). The IM-level
    /// builder can't enforce the inner type because the schema lives
    /// in the attribute the path named, not the IM message; the
    /// closure body is where the caller asserts the schema match
    /// (typically by calling a codegen-emitted typed writer).
    ///
    /// Idiomatic call patterns:
    ///
    /// ```ignore
    /// // Any `T: ToTLV`:
    /// .data(|w| 60u16.to_tlv(&TLVTag::Context(AttrDataTag::Data as u8), w))?
    ///
    /// // A bool, raw:
    /// .data(|w| w.bool(&TLVTag::Context(AttrDataTag::Data as u8), true))?
    ///
    /// // A codegen-emitted typed helper that already knows the tag:
    /// .data(|w| on_off::write_on_time_value(60u16, w))?
    /// ```
    pub fn data<F, E>(mut self, f: F) -> Result<AttrDataBuilder<P, 3>, E>
    where
        F: FnOnce(&mut P::Write) -> Result<(), E>,
    {
        f(self.p.writer())?;
        Ok(AttrDataBuilder {
            p: self.p,
            _f: PhantomData,
        })
    }

    /// Open the `Data` slot as a typed sub-builder.
    ///
    /// Closure-free counterpart to [`data`](Self::data) — hand back
    /// the codegen-emitted typed value builder for the attribute,
    /// already opened at `AttrDataTag::Data`. The caller fills the
    /// value, then calls `.end()` on the sub-builder; that close
    /// writes `Data`'s closing tag (for struct/array-valued attrs)
    /// and yields an [`AttrDataBuilder<P, 3>`]. The caller then
    /// `.end()`s once more to close the `AttrData` entry struct
    /// (the "double-end" pattern of the IM-client glue).
    ///
    /// Useful for struct- or array-valued attributes (e.g. ACL
    /// entries). For scalars prefer the closure-based [`data`].
    ///
    /// Soundness of the phantom typestate advance: see
    /// [`CmdDataBuilder::data_builder`].
    pub fn data_builder<B>(self) -> Result<B, TlvError>
    where
        B: TLVBuilder<AttrDataBuilder<P, 3>>,
    {
        let advanced = AttrDataBuilder {
            p: self.p,
            _f: PhantomData,
        };
        B::new(advanced, &TLVTag::Context(AttrDataTag::Data as u8))
    }
}

impl<P> AttrDataBuilder<P, 3>
where
    P: TLVBuilderParent,
{
    /// Close the `AttrData` struct and return the array builder so
    /// the caller can `.push()` another entry or `.end()` the array.
    pub fn end(mut self) -> Result<P, TlvError> {
        self.p.writer().end_container()?;
        Ok(self.p)
    }
}

impl<P, const F: usize> TLVBuilderParent for AttrDataBuilder<P, F>
where
    P: TLVBuilderParent,
{
    type Write = P::Write;

    fn writer(&mut self) -> &mut Self::Write {
        self.p.writer()
    }
}

impl<P, const F: usize> core::fmt::Debug for AttrDataBuilder<P, F>
where
    P: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}::AttrData<{}>", self.p, F)
    }
}

#[cfg(feature = "defmt")]
impl<P, const F: usize> defmt::Format for AttrDataBuilder<P, F>
where
    P: defmt::Format,
{
    fn format(&self, fmt: defmt::Formatter<'_>) {
        defmt::write!(fmt, "{:?}::AttrData<{}>", self.p, F);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::tlv::{
        Nullable, Octets, OctetsBuilder, TLVArray, TLVBuilderParent, TLVElement, TLVTag, TLVWrite,
        TLVWriteParent, TlvError, TlvErrorCode, ToTLVArrayBuilder,
    };
    use crate::utils::storage::WriteBuf;
    use crate::{AttrData, AttrPath, WriteReq, IM_REVISION};

    use super::{AttrDataArrayBuilder, WriteReqBuilder};

    type Root<'a, 'b> = TLVWriteParent<(), &'a mut WriteBuf<'b>>;

    fn root<'a, 'b>(wb: &'a mut WriteBuf<'b>) -> Root<'a, 'b> {
        TLVWriteParent::new((), wb)
    }

    fn attr_path(endpoint: u16, cluster: u32, attr: u32) -> AttrPath {
        AttrPath {
            endpoint: Some(endpoint),
            cluster: Some(cluster),
            attr: Some(attr),
            ..Default::default()
        }
    }

    #[test]
    fn minimal_write_round_trips_exact_bytes() {
        let mut buf = [0; 64];
        let mut wb = WriteBuf::new(&mut buf);

        WriteReqBuilder::new(root(&mut wb), &TLVTag::Anonymous)
            .unwrap()
            .write_requests()
            .unwrap()
            .push()
            .unwrap()
            .path(1, 6, 0x4001)
            .unwrap()
            .data(|w| w.u16(&TLVTag::Context(2), 60))
            .unwrap()
            .end()
            .unwrap()
            .end()
            .unwrap()
            .end()
            .unwrap();

        assert_eq!(
            wb.as_slice(),
            &[
                0x15, // WriteRequestMessage
                0x28,
                1, // TimedRequest = false
                0x36,
                2,    // WriteRequests[]
                0x15, // AttrData
                0x37,
                1,
                0x24,
                2,
                1,
                0x24,
                3,
                6,
                0x25,
                4,
                0x01,
                0x40,
                0x18, // Path list
                0x24,
                2,
                60, // Data
                0x18,
                0x18, // end AttrData, end WriteRequests
                0x24,
                0xFF,
                IM_REVISION, // InteractionModelRevision
                0x18,
            ]
        );

        let req = WriteReq::new(TLVElement::new(wb.as_slice()));
        assert!(!req.supress_response().unwrap());
        assert!(!req.timed_request().unwrap());
        assert!(!req.more_chunks().unwrap());

        let mut entries = req.write_requests().unwrap().iter();
        let entry = entries.next().unwrap().unwrap();
        assert_eq!(entry.data_ver, None);
        assert_eq!(entry.path, attr_path(1, 6, 0x4001));
        assert_eq!(entry.data.u16().unwrap(), 60);
        assert!(entries.next().is_none());
    }

    #[test]
    fn all_optional_fields_and_path_variants() {
        let wild = AttrPath {
            cluster: Some(0x1F),
            attr: Some(0),
            list_index: Some(Nullable::none()),
            ..Default::default()
        };

        let mut buf = [0; 128];
        let mut wb = WriteBuf::new(&mut buf);

        WriteReqBuilder::new(root(&mut wb), &TLVTag::Anonymous)
            .unwrap()
            .suppress_response(true)
            .unwrap()
            .timed_request(true)
            .unwrap()
            .write_requests()
            .unwrap()
            .push()
            .unwrap()
            .data_version(42)
            .unwrap()
            .path_from(&wild)
            .unwrap()
            .data_builder::<OctetsBuilder<_>>()
            .unwrap()
            .set(Octets(&[0xAB]))
            .unwrap()
            .end()
            .unwrap()
            .push()
            .unwrap()
            .path(1, 6, 0)
            .unwrap()
            .data_builder::<ToTLVArrayBuilder<_, u8>>()
            .unwrap()
            .push(&1)
            .unwrap()
            .push(&2)
            .unwrap()
            .end()
            .unwrap()
            .end()
            .unwrap()
            .end()
            .unwrap()
            .more_chunks(true)
            .unwrap()
            .interaction_model_revision(7)
            .unwrap()
            .end()
            .unwrap();

        let req = WriteReq::new(TLVElement::new(wb.as_slice()));
        assert!(req.supress_response().unwrap());
        assert!(req.timed_request().unwrap());
        assert!(req.more_chunks().unwrap());

        let mut entries = req.write_requests().unwrap().iter();
        let entry = entries.next().unwrap().unwrap();
        assert_eq!(entry.data_ver, Some(42));
        assert_eq!(entry.path, wild);
        assert_eq!(entry.data.tag().unwrap(), TLVTag::Context(2));
        assert_eq!(entry.data.octets().unwrap(), &[0xAB]);

        let entry = entries.next().unwrap().unwrap();
        assert_eq!(entry.data_ver, None);
        assert_eq!(entry.path, attr_path(1, 6, 0));
        assert!(TLVArray::<u8>::new(entry.data)
            .unwrap()
            .iter()
            .map(Result::unwrap)
            .eq([1, 2]));
        assert!(entries.next().is_none());

        assert_eq!(
            TLVElement::new(wb.as_slice())
                .structure()
                .unwrap()
                .find_ctx(0xFF)
                .unwrap()
                .u8()
                .unwrap(),
            7
        );

        // Forwarders: state 0 -> `TimedRequest`, state 1 -> `WriteRequests`,
        // state 3 -> `InteractionModelRevision`
        wb.reset();
        WriteReqBuilder::new(root(&mut wb), &TLVTag::Anonymous)
            .unwrap()
            .timed_request(true)
            .unwrap()
            .write_requests()
            .unwrap()
            .end()
            .unwrap()
            .interaction_model_revision(7)
            .unwrap()
            .end()
            .unwrap();
        let req = WriteReq::new(TLVElement::new(wb.as_slice()));
        assert!(!req.supress_response().unwrap());
        assert!(req.timed_request().unwrap());
        assert!(!req.more_chunks().unwrap());
        assert_eq!(req.write_requests().unwrap().iter().count(), 0);

        wb.reset();
        WriteReqBuilder::new(root(&mut wb), &TLVTag::Anonymous)
            .unwrap()
            .suppress_response(false)
            .unwrap()
            .write_requests()
            .unwrap()
            .end()
            .unwrap()
            .end()
            .unwrap();
        let req = WriteReq::new(TLVElement::new(wb.as_slice()));
        assert!(!req.supress_response().unwrap());
        assert!(!req.timed_request().unwrap());
        // On the wire, though skipped.
        assert!(!TLVElement::new(wb.as_slice())
            .structure()
            .unwrap()
            .find_ctx(1)
            .unwrap()
            .is_empty());
    }

    /// Pushes one `(1, 6, attr) = 0xDEAD_BEEF` entry into the open array.
    fn push_entry<P: TLVBuilderParent>(
        arr: AttrDataArrayBuilder<P>,
        attr: u32,
    ) -> Result<AttrDataArrayBuilder<P>, TlvError> {
        arr.push()?
            .path(1, 6, attr)?
            .data(|w| w.u32(&TLVTag::Context(2), 0xDEAD_BEEF))?
            .end()
    }

    #[test]
    fn entries_that_overflow_are_rewound_and_chunk_closes_with_more_chunks() {
        // Room for the array end, `MoreChunkedMessages`, the revision and the message end
        const TRAILER: usize = 1 + 2 + 3 + 1;

        let mut buf = [0; 64];
        let buf_len = buf.len();
        let mut wb = WriteBuf::new(&mut buf);
        wb.shrink(TRAILER).unwrap();

        let mut arr = WriteReqBuilder::new(root(&mut wb), &TLVTag::Anonymous)
            .unwrap()
            .write_requests()
            .unwrap();

        let mut written = 0;
        let last_complete = loop {
            let tail = arr.writer().get_tail();

            match push_entry(arr, written) {
                Ok(a) => {
                    arr = a;
                    written += 1;
                }
                Err(e) => {
                    assert_eq!(e.code(), TlvErrorCode::NoSpace);
                    break tail;
                }
            }
        };

        assert!(written > 0);
        assert!(
            wb.get_tail() > last_complete,
            "the failed push wrote nothing"
        );

        wb.rewind_tail_to(last_complete);
        wb.expand(TRAILER).unwrap();

        AttrDataArrayBuilder {
            p: WriteReqBuilder::<_, 3> { p: root(&mut wb) },
        }
        .end()
        .unwrap()
        .more_chunks(true)
        .unwrap()
        .end()
        .unwrap();

        assert!(wb.as_slice().len() <= buf_len);

        let req = WriteReq::new(TLVElement::new(wb.as_slice()));
        assert!(req.more_chunks().unwrap());

        let mut attr = 0;
        for entry in req.write_requests().unwrap().iter() {
            let entry: AttrData = entry.unwrap();
            assert_eq!(entry.path, attr_path(1, 6, attr));
            assert_eq!(entry.data.u32().unwrap(), 0xDEAD_BEEF);
            attr += 1;
        }
        assert_eq!(attr, written);
    }
}
