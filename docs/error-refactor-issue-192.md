# Addressing issue [#192](https://github.com/project-chip/rs-matter/issues/192) - `ErrorCode` variants

This document describes the intended end goal for this work and the process of
getting there. Getting to the end goal will require a number of incremental PRs,
hence, if the work stops half way, this document shall help any future implementer
to finish this work.

Firstly, the current error systems relies on having one global errors used across
the system, mainly `ErrorCode` and `ImStatusCode` (see image below). While this is
cheap to implement it pollutes APIs and makes it difficult to distinguish errors.

![](assets/rs-matter-microcrates-errors-current.svg)

Our target error system defines at least one error type per crate with clear boundaries
and explicit conversions between errors. Below is the final proposed design. Most errors
are handled close to where they happen, so few of these conversions are needed in the
end; see "Where errors are handled" below.

![](assets/rs-matter-microcrates-errors-target.svg)

---

# Migration order

The per-crate process is:

1. Pick the next crate in the order below.
2. Create a crate-wide error type with the entries that crate needs — renaming
   where the current name is poor, splitting where one variant absorbs several
   distinguishable failures, adding what is missing.
3. `impl From<NewCrateError> for Error` **in the new crate**. `error_type!`
   generates it, given `impl From<NewCrateCode> for ErrorCode`. This bridge is
   only needed until the clean-up in point 8.
4. Replace internal uses of `Error`/`ErrorCode` with `NewCrateError`, including
   function signatures.
5. Fix dependents that break.
6. Test, PR.
7. Repeat.
8. When every crate is done, clean up: delete `Error` and `ErrorCode` from `rs-matter-utils`,
   together with the bridges that `error_type!` generates and the
   `impl From<Code> for ErrorCode` of each crate.

How an error is traced back to where it happened on targets without `backtrace`,
and where it is logged, is described in "Tracing an error back to where it
happened" below. When one crate's error may convert into another's is described in
"Naming and conversion convention". Most do not.

**TODO**: Once this work is complete, replace this documentation with descriptions of
the latest design, usages and conventions for future work to follow.

## Working on a step

A step is one PR made of small commits, each reviewed on its own.

- Before writing code, add a section for the crate to Appendix B, marked "in
  progress": what the crate raises, the proposed codes, and the plan as numbered
  commits. Mark each commit done there, with what happened when it differed from
  the plan. When the step is done, replace the section with a record like the
  ones already there.
- Each commit builds and passes the tests on its own. Keep a commit to one
  change; when a change turns out to spread into other crates, measure it first
  (make it, count the errors per crate and file) and decide before fixing them.
  A step may have to leave something for a later one; the record says what and
  where (e.g. "Left for later" in the `dm-core` record).
- The checks for each commit:
  - `cargo check --workspace --all-targets` and
    `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo fmt --all --check`
  - the crate with `--no-default-features --features defmt`
  - `cargo test` for the crate, its dependents and `rs-matter` (the integration
    tests)
  - `cargo clippy --no-deps -- -Dwarnings` in `bloat-check`, which is a
    workspace of its own
- A change to a `codegen` template changes the generated `UnitTesting` cluster,
  which `rs-matter-codegen/src/idl.rs` checks against a snapshot
  (`TOKEN_STREAM_OUTPUT`). To regenerate it, have `test_unit_testing_cluster`
  write `cluster_internal(..).to_string()` to a file, then put that in place of
  the snapshot. Before that, compare the two: format both with `rustfmt` and
  compare them word by word (`git diff --no-index --word-diff`). Every
  difference should come from the template change.
- To measure flash, build `bloat-check` with `cargo build --release` before and
  after, and compare `size -A`. Build both from paths of the same length: the
  source paths in panic locations go into `.rodata`. Build both in the same
  session: the same commit can measure up to about 180 bytes differently in
  another session.

### Keeping flash down

Each crate's error converts into the errors of the crates above it. The
legacy `Error` never converted, so every conversion is new code. Five rules
keep it small:

- **Make conversions free where possible. This comes first.** Give each code
  the value of the code it converts into, as `TlvErrorCode` and
  `PersistErrorCode` do. Then the conversion compiles to nothing. This needs
  codes that map one to one. When several codes convert into one, a comparison
  stays, and values with gaps can make the code bigger, so measure it (see
  "Flash" in the step 8c record).
- **Keep a code in one byte.** At most one of its variants holds another code, and
  the others are flat. A second one costs a byte, and code at every `?`. See "One
  variant holds another code" in "Code values".
- **Keep each conversion as one copy.** A function called from generic or
  async code is copied into each caller. Mark a `From` impl, or a function
  that matches on a code, `#[inline(never)]` when this saves flash. Measure
  it. `GenCommHandler::check_armed` saved 300 bytes this way, and
  `networks_failure` in `net_comm.rs` 40.
- **Avoid a `match` on the values of an enum with gaps**, such as
  `ImStatusErrorCode`. It compiles to many comparisons, also when a `derive`
  generates it. A table of pairs is smaller.
- **Convert once, at the edge.** Where a function raises one error type from
  many `?`, convert at the end, not at each `?`. See "The cost: a wrap at the
  end of many handlers" in the step 7c record.

## Why this order

It is the **topological order of the crate graph**, cheapest-ready-first within
each tier. That is not an aesthetic preference — it is what avoids throwaway work.

Convert a crate *before* its dependencies and its internals still receive the
shared `Error` from below, so it needs `impl From<Error> for NewCrateError`: a
collapse of all ~79 `ErrorCode` variants onto that crate's set. Lossy, large, and
deleted later.

Convert in dependency order and every incoming conversion is from a crate that has
**already** been converted, so it is small, exhaustive, and **the conversion the
final design keeps**. No shim is thrown away.

Two consequences worth stating:

- **`rs-matter-utils` goes first.** It has no internal dependencies, so
  it is the only crate needing no incoming conversion at all. `Error` and
  `ErrorCode` stay in `utils` alongside its new error types until the clean-up
  at the end (point 8 above) — everything above keeps compiling against them
  until its own turn comes.
- **Step 5 is cheaper than the dependent count suggests.** With
  `From<NewCrateError> for Error` in place, a dependent doing `foo()?` into its own
  `Result<_, Error>` still compiles. Only sites that *name* the error type break —
  explicit annotations, `match` arms, errors stored in a field.

## The order

`macros` and `codegen` are **not** separate steps, despite having no dependencies
of their own. They emit code into other crates, so each template changes in the
step for the crate whose types it emits. For `macros` that is one step (`tlv`).
For `codegen` it is several, as its templates emit the types of different crates
— see Special cases below.

Each step changes one crate. Other crates change only as far as they must to
compile, e.g. the callers of a function whose signature changed. Work that does
not depend on the crate of a step, and especially mechanical work that touches
many files, goes into a step of its own, so that it does not hide the changes
that matter. Step 7c is an example: it was first planned as part of step 7.

The other way round, two small crates can share a step when the crates they
depend on, apart from each other, are already converted. Then the step still
needs no throwaway conversion. Steps 10 and 11 do this:

- `bdx` is tiny. Both it and `sc` depend on `transport`, and on nothing that
  comes later.
- `onboard` is small, and depends on `node`. Converting `node` first, in the
  same step, lets `onboard` use its new errors at once.

A crate with nothing to convert, like `rs-matter`, is not a step.

The order was planned again after step 7c. The steps after it were renumbered, and
step 7d was added for the storage of `dm-core`, which `node-core` uses. Step 8b
was split out of step 8 for the `Networks` trait of `node-core`, which
`rs-matter-dm` implements. Step 8c was split out of step 13: the cluster
handlers return `DmError` before `im` acts on it, as the record of step 8c
explains.

| # | crate / unit | distinct vars | `ErrorCode` mentions | `pub fn` | `pub(crate) fn` | notes |
|---|---|---|---|---|---|---|
| 1 | `utils` | 13 | 34 | 35 | 0 | no incoming conversion — the only such crate |
| 2 | **`tlv` + `macros`** *(Unit A)* | 5 | 77 | 67 | 1 | **+ the `ToTLV`/`FromTLV` trait signatures** |
| 3 | `crypto` | 4 | 37 | 7 | 0 |  |
| 4 | `pairing` | 4 | 30 | 10 | 0 |  |
| 5 | `cert` | 16 | 98 | 36 | 0 |  |
| 6 | `im-core` | 24 | 59 | 140 | 0 | widest boundary; `Status(ImStatusCode)` becomes available |
| 7 | `dm-core` | 12 | 49 | 30 | 0 | + the `codegen` templates that emit against `dm-core`'s traits; `dm-clusters` recompiles as the check |
| 7b | `ImStatusErrorCode` (`im-core`) | | | | | the `Status` of `ImError` and `DmError` can no longer hold `Success` |
| 7c | the struct builders (`codegen`) | | | | | the `ImClient` closures left by `im-core`; mostly mechanical |
| 7d | `KvBlobStore` and `Persist` (`dm-core`) | | | | | the storage error; `node-core` and the crates above it use `Persist` |
| 8 | `node-core` | 21 | 74 | 67 | 0 | three errors, one per module; see the record in Appendix B |
| 8b | `Networks` (`node-core`) | | | | | the trait and its helpers; implemented in `rs-matter-dm` |
| 8c | the cluster handlers (`codegen` + `rs-matter-dm`) | | | | | the handler and hook traits return `DmError`; mostly mechanical |
| 9 | `transport` | 21 | 167 | 116 | 19 | four errors: `NetworkError` for the networks and mDNS, which never reaches an exchange, `PacketError` for the message headers, `TransportError` for the exchanges, and `ImClientError` for the IM client; see the record in Appendix B |
| 10 | **`sc` + `bdx`** | 14 | 70 | 64 | 7 | both depend only on `transport`; three errors: `CommWindowError`, `ScError` and `BdxError`; see the record in Appendix B |
| 11 | **`node` + `onboard`** | 9 | 25 | 26 | 4 | `onboard` depends on `node`; `CommissionError` for the commissioner, and the errors of the crates below for `node`; see the record in Appendix B |
| 12 | **`im` + `respond`** | 7 | 23 | 23 | 7 | the IM acts on `DmError` from here on, and answers what it returned as an error before; two errors: `InteractionError`, internal to `im`, and `EventError` in `dm-core`; see the record in Appendix B |
| 13 | `dm` | 31 | 624 | 58 | 4 | what step 8c left: the network controllers and the client code; two errors: `NetCtlError` and `OtaError`; see the record in Appendix B |
| 14 | `stack` | 1 | 2 | 12 | 0 | returns the errors of the crates below. A `StackError` only if something turns out to need it |
| — | `rs-matter` | 0 | 0 | 0 | 0 | not a step — re-exports the crates below |

`pub fn` and `pub(crate) fn` count functions returning `Result<_, Error>`; those are
the signatures step 4 changes. Comments and `#[cfg(test)]` items are excluded
throughout. Unit rows sum their members and de-duplicate the variant set.

The counts were taken before step 1. Some have changed since: after step 7c,
`transport` has about 198 mentions in production code.

## Special cases

**Crates without `ErrorCode` usage — only two.** `rs-matter` (a 121-line facade) is not
a step of its own. `respond` (a thin dispatcher) is done with `im`, as its trait
`ExchangeHandler` is what the IM returns its errors to.

`dm-clusters` is *not* free, despite showing zero mentions: its source is generated,
and the generated output carries `ErrorCode` paths via `codegen`'s 25 template
mentions. The work is in the generator.

**The two generators must move with the crates they emit into.** `macros` and
`codegen` are not ordinary crates — their `ErrorCode` mentions sit inside `quote!`
templates describing code emitted elsewhere. They pair differently:

**Unit A — `macros` + `tlv` + the TLV trait signatures.** `rs-matter-macros` is
depended on by `rs-matter-tlv` alone. Three things must change together or nothing
compiles:

- the trait signatures, `traits.rs:50` `from_tlv(..) -> Result<Self, Error>` and
  `traits.rs:94` `to_tlv(..) -> Result<(), Error>`
- the macro templates, which emit *against* those signatures — e.g.
  `nullable_to_tlv` currently writes both the return type
  `Result<(), #krate::__private::Error>` and the body
  `Err(#krate::__private::ErrorCode::ConstraintError.into())`
- `tlv`'s own internals

Once the signature is `Result<(), TlvError>` the template body becomes
`Err(TlvError::ConstraintError)` — the `.into()` disappears.

**`codegen` is not one unit.** `rs-matter-codegen` is depended on by
`rs-matter-dm-clusters` alone, and is run from its `build.rs` into `OUT_DIR`. Its
templates emit the types of different crates, so each template changes in the
step of the crate whose types it emits:

| Template | Emits against | Step |
|---|---|---|
| Struct builders (`struct_out.rs`) | TLV, and the `ImClient` closures of `im-core` | 7c |
| `HandlerAdaptor` and the id lookups (`handler.rs`, `cluster.rs`) | `dm-core`'s `Handler` trait and lookups | 7 |
| Per-cluster handler traits (`handler.rs`) | the cluster handlers in `rs-matter-dm` | 8c |
| Event helpers (`event.rs`) | the event emitter of `dm-core`, implemented in `rs-matter-im` | `im` (12) |

So `codegen` still emits the legacy `Error` after step 7, in the templates of the
later steps.

**The derive ripple is one impl, not thirteen.** Changing the TLV trait error type
touches derive-generated code in 13 crates — `im-core` (9 derive files, 40 call
sites), `dm` (16/20), `tlv` (4/31), `sc` (4/11), `codegen` (2/13), `dm-core` (2/6),
`im` (1/8), `node-core` (5/4) and five more. But every unconverted consumer still
returns `Error`, so a single `impl From<TlvError> for Error` in `tlv` keeps all of
them compiling through `?`. Each consumer gets its own conversion later, on its own
turn. The same holds for `dm-core`: a bridge from the legacy `Error` into
`DmError` keeps the unconverted handlers compiling.

**`im-core` has the widest boundary**: 140 `pub fn` returning `Result<_, Error>`,
against 59 mentions and 24 distinct variants. The vocabulary is modest; the
signature churn is not. It is also the home of `ImStatusCode`, so this is where
`Status(ImStatusCode)` first becomes available as a payload variant.

**`dm` is the largest crate**: 624 mentions, 31 distinct variants, 62
signatures — but only 2 dependents (`rs-matter`, `stack`), so it ripples almost
nowhere. Most of it is the cluster handlers, which only need `DmError` from
below, so they moved in step 8c. The rest lands at #13 because it depends on
nearly everything.

## Naming and conversion convention

### Codes

Variant names are local to a crate. Nothing `dm` calls its variants affects what
`cert` or `tlv` call theirs.

- **A code exists for a caller.** If a caller could plausibly act on the difference
  between two failures, they are two codes. If no caller could, they are one code,
  and the log has the details.
- **A code says what happened, not who caused it.** A crate often cannot tell
  whether an input came from the peer, from storage or from the node's own code. The
  caller can, and it decides how to answer.
- **A failure that is impossible unless the code is wrong gets no code**, e.g. one
  on a length fixed by a type or a constant: it is an `unwrap!`. Never panic on data
  that comes from storage or that a peer can reach: a wrong guess becomes a boot
  loop or a remote reboot.
- **The errors of code that drives an exchange have two codes in common.**
  `ImClientError`, `ScError` and `BdxError` have `Transport(TransportErrorCode)` for an
  exchange that failed, and `Status(..)` for the status the peer answered with. To save
  flash, one of the two can be a list of flat codes instead, e.g. `StatusBusy` in
  `ScError` and `TransportTxTimeout` in `ImClientError` (see "Code values"). The other errors have no `Transport`, as their code never
  sees the exchange: `im-core` (`ImError`) only reads and writes messages, and for a
  cluster handler (`DmError`) the Interaction Model sends the reply.

### Conversions

Each crate has its own error so that a `?` cannot carry an error past the code that
should handle it. So the errors of two crates do not convert into each other by
default, and a `?` between them does not compile. Where that happens, there are
three choices, in this order:

1. **Handle the error.** Answer the peer, try something else, or log it and go on.
2. **Return it as it is.** A function that does nothing but crypto returns
   `CryptoError`, and one that only writes to a buffer returns `BufferError`.
3. **Map it by hand**, where it does end the operation:

   ```rust
   // Not sent: after a restart, its counter could be used again
   .map_err(|e| e.convert(TransportErrorCode::Persist))?
   ```

   A comment says why, unless the documentation of the code already does.

The same mapping in more than a handful of places is a sign that the errors are
split wrongly. Often the functions below should return their own error (choice 2), or
an error type is missing: without `PacketError`, about 40 places in the message
headers would map a `BufferError`.

A `From` is the exception. Add one only if a `?` with it is right in every function
that returns the target error, also in those not written yet. Two kinds pass this
test:

- **All of the target's errors are handled in one way, in one place.** `BufferError`
  converts into `PacketError`, as the runner drops a packet with any of its codes.
  `TransportError`, `ScError`, `ImError` and `TlvError` convert into `ImClientError`, as
  each of them ends the call. `TransportError`, `TlvError` and `CryptoError` convert into
  `ScError`, as each of them ends the handshake, and one place tells the peer.
  `ScError`, `ImClientError`, `TransportError`, `TlvError` and `CertError` convert into
  `CommissionError`, as each of them ends the commissioning, and one place rolls the
  device back.
- **The target is the answer to the peer**, and each code of the source has one
  status that is right for every handler. `TlvError` and `PersistError` convert into
  `DmError` for this reason.

These do not pass it:

| No conversion from | into | because |
|---|---|---|
| `TlvError`, `ImError`, `DmError` | `TransportError` | they belong in the reply, and a `?` would end the exchange without one |
| `CryptoError`, `PersistError`, `BufferError` | `TransportError` | they end an exchange in a few places only |
| `TransportError`, `ImClientError` | `DmError` | they are about another node, and the handler picks the status for its own peer |
| `NetworkError`, `PacketError` | `TransportError` | the runner handles them, and the exchanges go on |
| `NetCtlError` | `DmError` | `ScanNetworks` and `ConnectNetwork` answer with a networking status instead, if there is one |
| `ScStatusErrorCode`, `BdxStatusErrorCode` | `ScError`, `BdxError` | in a cluster handler, `Err(status.into())` is the answer to the peer; here it would say that the peer has sent the status |

The conversions of steps 3 to 8 are older than this rule. Each is checked against it
when the crate that uses it is converted.

The bridges into the legacy `Error` are not part of this. They are temporary, and go
with it.

### Hooks

A hook is a trait that an application or a platform implements and that a cluster handler
calls, whether or not its name ends with `Hooks`: `FanControlHooks`, `WifiDiag`, `NetCtl`.

1. **A hook returns `DmError`.** The handler answers the peer with the error of the hook, so
   the hook picks the status: `Err(ImStatusErrorCode::ResourceExhausted.into())`. It can also
   be a status that only the cluster has: `Err(StatusCodeEnum::InvalidURL.into())`. A
   hook whose error is only logged returns `DmError` too, e.g. `LevelControlHooks`: the log
   then tells what went wrong, and there is no other error to learn.
2. **A hook has its own error only for an outcome that neither kind of status can express.**
   There are three: `NetCtlError` (a networking status, and a caller without a peer),
   `ModeChangeError` (a status code with a text, in the response) and `OtaError` (the end of a
   transfer).
3. **A function returns an error type: not a bare code, and not `()`.** An error can have a
   source, a backtrace and the place where it happened, and a code cannot. Clippy warns about
   `()` too (`result_unit_err`).

The errors of a platform do not convert into `DmError`, so a hook cannot pass one on by
mistake.

The network drivers are not hooks: UDP, TCP, BTP and PAFTP run below the exchanges and never
answer a request. They return `NetworkError`.

To an application, it comes down to what its code does:

| The code | Returns | For |
|---|---|---|
| answers a request: a cluster handler or a hook | `DmError` | the status to answer with |
| makes a request to another node | `ImClientError` | the status which that node answered with, an invalid response, or an exchange that failed |

`ImError` is the part of `ImClientError` that is read from the response. An application sees it
when one request has several answers, e.g. one per attribute. `InteractionError` is internal
to `rs-matter-im`.

### Defining an error

Each crate defines its error with `error_type!` from `rs-matter-utils`: a newtype
over `Error2` with the crate's code. A crate can have several, one for each part
whose errors are handled in a different place, as `transport` does.

```rust
rs_matter_utils::error_type!(
    /// The error of a request to another node.
    pub ImClientError, ImClientErrorCode
);
```

`error_type!` also generates the bridges from the code and from the newtype to the
legacy `Error`, so the code only needs `impl From<ItsCode> for ErrorCode`. The
newtype dereferences to the `Error2`, e.g. for its `details` and `backtrace`.

The orphan rule forbids `impl From<OtherError> for ItsError` when both are `Error2`
types, but allows it for the newtype. Where a conversion passes the test above, write
it with `error_from!`:

```rust
// Converts the code with `From<TransportErrorCode> for ImClientErrorCode`
rs_matter_utils::error_from!(TransportError => ImClientError);
```

A body after the types replaces the conversion of the code, e.g.
`error_from!(TlvError => ImError, |err| err.convert(ImErrorCode::InvalidResponse).into())`.

Both `error_from!` and a mapping by hand go through `convert`. With `alloc` and
`backtrace`, it keeps the converted error as the source of the new one
(`new_with_details`): the new error captures its own backtrace, and `Debug` prints
its code and backtrace, then those of the source. The bridge from `Error2` to `Error`
does this too. When backtraces are disabled at run time (e.g. `RUST_BACKTRACE` is not
set) and the error has no source of its own, it is not kept, as it would add only its
code at the cost of an allocation. Without these features, only the code is
converted.

## Code values

Errors are passed on and converted with `?` in hundreds of places. So the form and the
values of a code have a large effect on flash. Two patterns keep it under control:

1. **One byte.** One variant holds another code, and all the others are flat.
2. **Free conversions.** A code has the same numeric value as the code it converts into.

Use them for the codes that are returned or converted in many places. Other codes can
have any form and any values.

### One variant holds another code

```rust
pub enum ScErrorCode {
    Transport(TransportErrorCode),
    StatusBusy,
    StatusNoSharedTrustRoots,
    // ... the other codes, none of which holds anything
}
```

Often the variant that holds a code is `Status(..)`, e.g. in `ImErrorCode`. An enum of this
form takes one byte. The compiler stores the code inside as it is, and gives the flat
variants values which that code does not use. This works if:

- **Only one variant holds a code.** With two, the enum takes two bytes: one to tell
  which of them it is, and one for the code inside.
- **The code inside takes one byte.** A `#[repr(u16)]` on it is enough to lose this.
- **The enum itself has no `#[repr(u8)]`.** With it, there is always a byte for the
  variant.
- **There are not too many flat variants.** They have to fit into the values which the
  code inside leaves free. `ImStatusErrorCode` leaves room for 123.

The second byte is not free: every `?` then sets and keeps two values rather than one.
For `ScErrorCode`, a `Status(ScStatusErrorCode)` next to `Transport(..)` took 944 bytes
on thumbv7em, nearly all of it in the CASE and PASE responders.

So an error that needs the codes of two others holds one of them, and lists the codes of
the other one by one, with a prefix: `DmErrorCode` has `TlvMalformed` and so on,
`ScErrorCode` has `StatusBusy` and so on, and `ImClientErrorCode` has `TransportNoSession`
and so on. List the shorter one.

| Code | Holds | Flat |
|---|---|---|
| `ImErrorCode` | `Status(ImStatusErrorCode)` | `InvalidResponse`, and the 15 status codes of a cluster |
| `ImClientErrorCode` | `Status(ImStatusErrorCode)` | those of `ImErrorCode`, the codes of `TransportErrorCode`, and `Session` |
| `DmErrorCode` | `Status(ImStatusErrorCode)` | the TLV codes, its own, and the 15 status codes of a cluster |
| `ScErrorCode` | `Transport(TransportErrorCode)` | the statuses of the peer, and its own |
| `FailSafeErrorCode` | `Fabric(FabricErrorCode)` | its own |
| `NetworksErrorCode` | `Persist(PersistErrorCode)` | its own |
| `HandoverErrorCode` | `FailSafe(FailSafeErrorCode)` | its own |

`ImStatusCode` and `ScStatusCode` have the same form, with `Error(..)`. Each of the error
codes has a test, `code_is_one_byte`, as the language does not promise this layout.

The conversion from the code inside is free as well, e.g. the one from
`TransportErrorCode` into `ScErrorCode`: the byte stays the same.

There are two exceptions. Both are used in a few places only, all of them in one crate:

- `BdxErrorCode` takes four bytes. With one byte, a node with a BDX reader and a writer is
  about 120 bytes smaller, and the code has to list more than 20 codes one by one.
- `CommissionErrorCode` takes two bytes. Five of its variants hold a code, as what the
  device answered is worth showing to the user. Only a commissioner has it.

### Free conversions

A conversion between two codes compiles to nothing if each code of the source has the
same numeric value as the code of the target that it converts into. If the values
differ, every `?` gets a few extra instructions. This needs codes that map one to one.

| From | Into | The values are the same because |
|---|---|---|
| `TlvErrorCode` | `DmErrorCode` | both list the codes in the same order, see below |
| `ImErrorCode` | `ImClientErrorCode` | both hold an `ImStatusErrorCode`, and the flat codes of `ImErrorCode` are the first ones of `ImClientErrorCode`, in the same order. `Status` has to be the last variant of both: with it first, the values are the same too, but the compiler does not see that the code is only copied, and the conversion takes about 100 bytes |
| `BufferErrorCode` | `PacketErrorCode` | both list the codes in the same order |
| `CryptoErrorCode` | `CertErrorCode` | both list the codes in the same order, and each has the value of the same legacy `ErrorCode` |
| `TlvErrorCode`, `CryptoErrorCode`, `CertErrorCode`, `PersistErrorCode` | the legacy `ErrorCode` | each code is written as `ErrorCode::.. as u8`, until the bridges are gone |

A test checks the values, as nothing else would notice: with other values the code is
still correct, only bigger.

`TransportErrorCode` into `ImClientErrorCode` maps one to one, but is not free: the flat
variants of `ImClientErrorCode` start at `0x02`, and `TransportErrorCode` at `0x00`. With
the same values the IM client is 122 bytes smaller, but the CASE and PASE responders are
384 bytes bigger, as they hold a `TransportErrorCode` too. So measure such a change for the
other users of the code as well.

The conversion from `TlvError` into `DmError` needs the most care, as `DmErrorCode`
follows both patterns. Handlers use it in hundreds of places. The TLV codes need values
that:

1. are not used by any IM status code, as both kinds share `DmErrorCode`, and
2. are the same in `TlvErrorCode` and in `DmErrorCode`.

`DmErrorCode` cannot write these values down itself, as the compiler picks the values of
its flat variants. Instead it gets the right ones from the order of its variants, see
"How `DmErrorCode` gets the same values" below. The next sections list the values, so that
we can see in one place that they do not clash. A new error on a hot path like this one
adds its values here.

### The value ranges

| Range | Used by |
|---|---|
| `0x00` | Nothing in `DmErrorCode`. It is the wire value of `Success`, which is not an `ImStatusErrorCode` |
| `0x01` | `ImStatusErrorCode::Failure` |
| `0x02`-`0x0F` | `TlvErrorCode` (7 used, the rest free for new TLV codes) |
| `0x10`-`0x7C` | Nothing. The compiler gives values from `0x0A` on to the codes of `DmErrorCode` that come after `Status` |
| `0x7D`-`0xD1` | `ImStatusErrorCode` |
| `0xD2`-`0xFF` | Nothing. Kept free because the spec adds new status codes here |

`ImStatusCode`, which adds `Success` to the failures, is not in this table: it
is not part of any error code. In memory its `Success` is `0x02`, which the
compiler picks (see "A status that is not `Success`" in Appendix B).

### `TlvErrorCode`

| Code | Value |
|---|---|
| `Malformed` | `0x02` |
| `TypeMismatch` | `0x03` |
| `NotFound` | `0x04` |
| `InvalidValue` | `0x05` |
| `CapacityExceeded` | `0x06` |
| `UnexpectedNull` | `0x07` |
| `NoSpace` | `0x08` |

They start at `0x02`, as `0x00` and `0x01` are `Success` and `Failure`. Each TLV code also
has the value of the legacy `ErrorCode` it maps to, which keeps the bridge to the legacy
`Error` free. For that, the first legacy code has an explicit value, `InvalidData = 2`.

`TlvErrorCode` must list its codes in the order of their values. The section after the
next one explains why.

### `ImStatusCode`

These are the values from the Matter spec:

| Value | Status | Value | Status |
|---|---|---|---|
| `0x00` | `Success` | `0x94` | `Timeout` |
| `0x01` | `Failure` | `0x9B` | `UnsupportedNode` |
| `0x7D` | `InvalidSubscription` | `0x9C` | `Busy` |
| `0x7E` | `UnsupportedAccess` | `0x9D` | `AccessRestricted` |
| `0x7F` | `UnsupportedEndpoint` | `0xC3` | `UnsupportedCluster` |
| `0x80` | `InvalidAction` | `0xC5` | `NoUpstreamSubscription` |
| `0x81` | `UnsupportedCommand` | `0xC6` | `NeedsTimedInteraction` |
| `0x85` | `InvalidCommand` | `0xC7` | `UnsupportedEvent` |
| `0x86` | `UnsupportedAttribute` | `0xC8` | `PathsExhausted` |
| `0x87` | `ConstraintError` | `0xC9` | `TimedRequestMisMatch` |
| `0x88` | `UnsupportedWrite` | `0xCA` | `FailSafeRequired` |
| `0x89` | `ResourceExhausted` | `0xCB` | `InvalidInState` |
| `0x8B` | `NotFound` | `0xCC` | `NoCommandResponse` |
| `0x8C` | `UnreportableAttribute` | `0xCD` | `TermsAndConditionsChanged` |
| `0x8D` | `InvalidDataType` | `0xCE` | `MaintenanceRequired` |
| `0x8F` | `UnsupportedRead` | `0xCF` | `DynamicConstraintError` |
| `0x92` | `DataVersionMismatch` | `0xD0` | `AlreadyExists` |
| | | `0xD1` | `InvalidTransportType` |

### How `DmErrorCode` gets the same values: the order of its variants

`DmErrorCode` looks like this (the full version is in the `dm-core` record of
Appendix B):

```rust
pub enum DmErrorCode {
    TlvMalformed,
    TlvTypeMismatch,
    // ... the other TLV codes
    Status(ImStatusErrorCode),
}
```

We cannot write `TlvMalformed = 0x02` here. Rust allows an explicit value only
when the enum has `#[repr(u8)]`, and with `#[repr(u8)]` the `Status` variant
needs a second byte: one byte to say which variant it is, and one for the
`ImStatusErrorCode`. Without `#[repr(u8)]`, the whole enum fits in one byte, but the
compiler chooses the values of `TlvMalformed`, `TlvTypeMismatch` and the rest.

The compiler always chooses values that no `ImStatusErrorCode` uses, so these
variants never clash with a status. With `#[repr(u8)]` on `ImStatusErrorCode`,
both the MSRV (1.92) and current compilers give them `0x02`, `0x03`, `0x04` and
on, in the order they are written in the enum. Without it, 1.97 and older give
them `0xD2` and on.

That is why the order matters. Example:

- `TlvErrorCode` lists `Malformed` first and gives it `0x02`.
- `DmErrorCode` lists `TlvMalformed` first, and the compiler gives it `0x02`.
- So `Malformed` and `TlvMalformed` have the same value, and converting one
  into the other costs nothing.

If `DmErrorCode` listed `TlvTypeMismatch` first, it would get `0x02`, while
`TlvErrorCode::TypeMismatch` is `0x03`. The code would still be correct, as the
`From` is a `match` on the names, but each `?` would cost a few bytes.

The rules:

- `DmErrorCode` lists the TLV codes first, in the same order as
  `TlvErrorCode`. Both enums say so in a comment next to the variants.
- They have a `Tlv` prefix, e.g. `TlvMalformed`, so that they stand apart from
  codes that `DmErrorCode` may get of its own later.
- A code of `DmErrorCode`'s own goes after `Status`. Its value does not matter,
  as nothing converts into it.
- A test checks that each `Tlv` variant has the same byte as its `TlvErrorCode`
  and that `DmErrorCode` is one byte. It also runs on the oldest supported Rust
  version (1.92), in case an older compiler chooses the values differently.

Codes in different enums may share a value, e.g. `ImErrorCode::InvalidResponse`
also gets `0x02`. That is fine, because no enum holds both.

## Where errors are handled

The aim is to need few conversions (see "Conversions" above):

- An error is handled by the first caller that can turn it into something for the
  peer. Until then it is passed up unchanged.
- An error that corresponds to an IM status is handled inside `rs-matter-im` and
  written into the reply. A request that cannot be parsed is answered with a Status
  Response carrying `INVALID_ACTION`, and the interaction ends. Data that cannot be
  decoded inside an otherwise valid request is answered per path: for a command
  field, `INVALID_COMMAND` when it is missing or of the wrong type, and
  `CONSTRAINT_ERROR` when its value is outside its constraints; for an attribute
  value, `CONSTRAINT_ERROR`. See "Which status, for the IM" in the `dm-core`
  record.
- `InteractionModel::handle` returns only the errors of the `Exchange` itself: a
  send or receive that failed, a timeout, a session that is gone.

The Matter spec asks for this, and the CHIP SDK works this way: its
`InteractionModelEngine::OnMessageReceived` turns the status of each request
handler into a Status Response, and returns only the error of sending it. In
rs-matter, this is so since the `im` step (12).

With errors handled this way, the one large boundary left is from `TlvError` to the
error of the cluster handlers in `rs-matter-dm-core`. The generated cluster code and
the handlers cross it at a great many `?`, so this conversion should compile to
nothing: either the handler error embeds `TlvErrorCode`, or its codes have the same
numeric values as the `TlvErrorCode` ones. The bridge from `TlvErrorCode` to the
legacy `ErrorCode` already works like that.

## Tracing an error back to where it happened

With `alloc` and `backtrace`, a converted error keeps the original as its source,
so `Debug` shows where each error in the chain happened. Without them, as on most
embedded targets, a conversion keeps only the new code. A log then shows e.g. that
a certificate was rejected with `InvalidFormat`, but not which TLV read failed.
Three things pull against each other: the information, the flash it costs, and
logs that stay readable.

What others do:

- OpenThread passes errors up as plain codes (`SuccessOrExit`, about 1,850 uses in
  its core) without logging them, and logs once where an error is handled
  (`LogWarnOnError(error, "send petition response")`, about 50 uses).
- CHIP does the same by default. With `CHIP_CONFIG_ERROR_SOURCE`, which is off by
  default, every `CHIP_ERROR` also carries the file and line where it was
  created, and its `LogErrorOnFailure` macros print them.

### Recording where an error happened

The `error-location` feature of `rs-matter-utils` (also of `rs-matter`) makes
`Error2` and the legacy `Error` record a short chain of places: where the error
was created, followed by each place where it was converted into another error
type, up to `MAX_ERROR_LOCATIONS` in all. Later conversions are not recorded.
`MAX_ERROR_LOCATIONS` is 4 by default, and the features `max-error-locations-3`,
`max-error-locations-2` and `max-error-locations-1` lower it (each also turns on `error-location`; when
several are on, the largest wins, as with the other `max-*` features).
`Error2::locations` returns them, and `Debug` and `defmt::Format` print them. For
example, a function that returns the legacy `Error` and calls `CertRef::pubkey()?`
on a certificate without a public key gets:

```text
Error::InvalidData at rs-matter-tlv/src/read.rs:992:28, via rs-matter-cert/src/lib.rs:643:12, via src/main.rs:8:18
```

The `TlvError` was created in `rs-matter-tlv`, converted into a `CertError` at the
`?` in `CertRef::pubkey`, and into the legacy `Error` at the `?` of the caller.

The places come from `#[track_caller]` on the functions that create an error
(`Error2::new`, `Error::new`, the `From` of a code, and the `From` of a foreign
error such as `std::io::Error`), and on the ones that convert one (`convert`, the
`From` impls that `error_from!` generates, and the bridges to the legacy `Error`).
A `#[track_caller]` `From::from` sees the `?` that calls it, and so does
`.into()`, so the recorded place is the line of that `?` or `.into()`. A
conversion that goes through a function pointer, e.g. `map_err(Into::into)`,
records a line in `core` instead; `map_err(|e| e.into())` or `?` record the
caller's line.

The macros add `#[track_caller]` according to the features of
`rs-matter-utils`, not of the crate that expands them, like the `defmt` impl of
`error_type!`.

Recording writes no log line. Without the feature nothing changes: the chain is
a zero-sized field, and no function gets `#[track_caller]`. With it, each error
value grows by `4 * MAX_ERROR_LOCATIONS` bytes on 32-bit targets (16 bytes by default), and
so does every `Result` and future that holds one. Every place that creates or
converts an error passes a `Location`, which is 16 bytes of `.rodata` on 32-bit
targets, and the file names are added once each.

This costs a lot of flash, so the feature is for debugging. Measured with
`bloat-check` on thumbv7em, where the build without the feature has 287,240 bytes
of `.text`:

| Places recorded (`MAX_ERROR_LOCATIONS`) | `.text` [B] | `.rodata` [B] | `.bss` [B] |
|---|---|---|---|
| 1 | +58,064 | +21,360 | +104 |
| 2 | +92,928 | +21,932 | +128 |
| 3 | +113,184 | +21,932 | +224 |
| 4 | +124,600 | +21,932 | +248 |

Each column is the growth of that section over the build without the feature.
`.rodata` depends on the length of the source paths, as `bloat-check` uses the
crates by absolute path. Most of the growth comes from the error sites
themselves, each of which now passes and stores a `Location`, and from the larger
error value in every `Result`. Moving the handling of the chain out of line saves
less than 3%. Two places, where the error was created and its first conversion,
already answer which crate a generic error came from, for about 30 KB less than
four.

### Is one location enough?

No. The place where a generic error is created is often in generic code: a
`TlvError` points at a line in `rs-matter-tlv`, which does not say whether the
certificate code or the IM was reading. This is why the chain also records each
conversion: the next place is the `?` in e.g. `rs-matter-cert` that converted
the `TlvError` into a `CertError`.

Two other ways to get more were considered, and are not done:

- `#[track_caller]` on the public fallible functions of the low-level crates,
  e.g. the TLV accessors and `WriteBuf`/`ReadBuf`, only with `error-location`. The
  recorded place would then be the line that called them. This needs the
  attribute on every function between the public one and the place that creates
  the error, and closures cannot have it.
- A `debug!` at each conversion, as a verbose mode that is filtered per module.

### Where to log

An error is logged once, where it is handled: where it ends as a status, a
dropped message or a failed step. Turning on `error-location` then adds the
origin to those lines, and never adds lines of its own. The places:

1. The responder loop, when it abandons an exchange (`respond_once`).
2. The IM, where an error becomes a status.
3. CASE and PASE, where a handshake fails.
4. The transport, where it drops a message.
5. A background task that gives up or retries, e.g. persisting or reporting.
6. The commissioner, where a step fails.

The level depends on who caused the failure:

- The node itself, e.g. `NoMemory`, `BufferTooSmall` or a bug: `warn!` or
  `error!`. It is rare, and it needs fixing.
- A peer: `warn!` once when it ends a handshake or a commissioning, which is rare
  and matters when two products do not work together. `debug!` for each failed
  path of a request and for each dropped message, as a peer decides how often
  these happen.
- An ordinary outcome, e.g. `NoSpace` when a report is split into chunks, the end
  of a list, a lookup that finds nothing, or `Busy`: no log.

Never at each `?`, at each conversion between the crates' errors, or for each item
of a request.

One more kind of place logs on its own: a conversion that drops information that
the error cannot carry, e.g. an mbedtls, openssl, `der` or I/O error mapped to a
code. There, a `debug!` with the original error. With `defmt`, the format string
costs no flash, and the file and line come from the debug info
(`defmt-print --show-location`). Below the `debug` level it compiles to nothing.

The error is printed with `{:?}` at these places, so that the recorded places
show with `log` too. `Display` leaves them out.

What the code does at these places now:

- The IM invoker logs a failed path with `debug!`, and with `warn!` only when the
  status is `FAILURE`, i.e. when the node could not answer with a more specific
  status. Statuses from the path expansion, e.g. an
  unsupported attribute, are logged with `debug!`.
- The IM logs an invalid request, e.g. an invalid read or subscribe request, an
  invalid opcode, or a group message with an opcode that cannot be one, with
  `debug!`.
- The CASE and PASE responders log a failed handshake with `warn!`, once, where
  they answer it with a status. The initiators log why a handshake failed with
  `debug!`, and leave the `warn!` to their caller: `initiate.rs` for CASE, the
  commissioner for PASE.
- The commissioner logs a failed commissioning with `warn!`, once, with the step
  that failed. A cancel is not logged.
- The transport logs a message that it drops because of an error with `debug!`.
- The crypto backends log input that cannot be used, e.g. an invalid key or
  signature, with `debug!`. An allocation failure is still an `error!`.
  `rs-matter-cert` logs a `der` error with `debug!` where it maps it to
  `InvalidFormat`.

The other places log the errors with `warn!` or `error!` as before. Their levels
are to be revisited when their crates are converted.

- The IM logs a path or a request that it answers with `FAILURE` with `warn!`, and
  one that it answers with any other status with `debug!`.
- `respond_once` gets only exchange errors. It logs one with `warn!` when the peer
  stopped answering or the session is gone, and with `error!` otherwise.

## A note for the `dm-core` step: not every error is a status

When `rs-matter-dm-core` gets its own error, the obvious shape for it is the set
of Matter status codes - a cluster handler fails, and that failure becomes a
status field in the response. Mostly that is right.

There is one case where it is not, and it is easy to miss because the wrong
version still compiles.

`TlvErrorCode::NoSpace` means "the TLV writer ran out of room". It is not a
failure to report to the peer - it is a signal that the response must be split
into chunks and continued in the next message. The interaction model acts on it
in `rs-matter-im/src/invoker.rs`:

```rust
let result = self.read(attr, &mut *tw).await;   // calls the cluster handler

match result {
    Ok(()) => Ok(None),
    Err(e) if e.code() != ErrorCode::NoSpace => {
        tw.rewind_to(pos);
        Ok(attr.status(e.into()))               // a real failure -> status
    }
    Err(e) => Err(e),                           // out of room -> chunk and retry
}
```

The handler's error type therefore carries two different kinds of thing: real
failures, which become a status, and "the buffer filled up", which has to pass
through untouched.

If the handler's error were exactly the status-code set, `NoSpace` would have to
be mapped to *some* status, and this code could no longer tell the two apart. It
would write a status where it should have chunked - and both branches typecheck,
so nothing would complain. Long reads would quietly return a truncated response.

So the handler error needs either a variant that is not a status, or a separate
way to carry this one signal. Worth settling before the `dm-core` step rather
than after.

A related constraint, for the same step: the TLV builder's closure-taking methods
(`TLVBuilder::with_some`, `with_non_null`, `TLVWrite::str_cb`, and friends) are
generic over the caller's error with a `From<TlvError>` bound, because their
bodies do TLV work of their own. Cluster handlers pass closures to them, so
whatever `dm-core` ends up with has to implement `From<TlvError>`.

### A shape for the handler error

The only TLV code that `rs-matter-im` acts on is `NoSpace`: it chunks the
response. The only status it acts on is `CONSTRAINT_ERROR` when it reads the
items of a list one by one (`rs-matter-im/src/lib.rs`): a handler such as
`desc.rs` returns it when the index runs past the end, and the IM takes it as the
end of the list. Every other error becomes a status, picked by where it happened.

So apart from the statuses, the handler error needs only `NoSpace`. A first
proposal was `{ NoSpace, Tlv, Status(ImStatusCode) }`, with every other TLV code
collapsed into `Tlv`. It is not the target: a collapse is a compare at every `?`
between the TLV calls and the handlers, and these are many. The target keeps
every TLV code at the value it has in `TlvErrorCode`, so the conversion compiles
to nothing. See "The codes" in the `dm-core` record of Appendix B.

### Handlers that end on a builder call

Done in step 7c (see its record).

The builders that `codegen` generates for the cluster structs
(`codegen/src/idl/struct_out.rs`) only do TLV work, but returned the legacy
`Error`. They should return `TlvError`. Most handlers end on one of them:

```rust
fn device_type_list<P: TLVBuilderParent>(..) -> Result<P, Error> {
    ...
    builder.end()   // the builder's own Result
}
```

When the builders return `TlvError` and the handlers anything else, that tail no
longer type-checks: `?` converts an error in the middle of a chain, but not the
value of the tail. Trying it showed 214 such places in `rs-matter-dm` and 4 in
`rs-matter-onboard`. The ways out:

- Wrap each tail, `Ok(builder.end()?)`. This copies the `Ok` value, often a
  builder of a few words, from one `Result` into the other, and at
  `opt-level = "z"` the copy and the branch stay even when the error conversion
  compiles to nothing. About 10 bytes each on x86_64: step 3 of `im-core` removed
  21 such wraps and saved 208 bytes. Only the handlers that a firmware links
  count, so for a device with a handful of clusters this is a few hundred bytes.
- Make the builders generic over the caller's error, `E: From<TlvError>`. The
  tail then type-checks, but every `?` in a chain leaves `E` open ("type
  annotations needed"), as `CmdDataBuilder::data` showed in step 4 of `im-core`.
  Not workable.
- Have the builders return `DmError`, which holds every TLV code (see "The
  codes" in the `dm-core` record of Appendix B). But the builders also build the requests of `ImClient`, whose
  closures should return `TlvError` (see "Done in step 7c" in the `im-core`
  record). A handler error has no meaning in a request.

So the wraps are the way, with their cost measured on thumbv7em for a realistic
set of clusters.

This was done in step 7c, after `dm-core`, not as part of it. The builders are
not part of `dm-core`, and nothing in the `dm-core` step depends on them. Each
wrap is in its final form whenever it is made: when the handlers in
`rs-matter-dm` move to `DmError` (step 8c), a tail that ends on a builder needs
a wrap either way, `TlvError` into `DmError` if the builders have changed, or
the legacy `Error` into `DmError` if they have not. With the struct builders
returning `TlvError`, the build closures of `ImClient` return `TlvError` too,
which finished what the `im-core` step left (see "Done in step 7c" in its
record).

---

# Appendix A - ErrorCode / ImStatusCode usage by crate (production code only)

These counts are from before the `tlv` step and are not updated as the crates are
converted.

Generated from source. Counts qualified-path mentions (`ErrorCode::X`, `ImStatusCode::X`) in each crate's `src/`, with **line comments and every `#[cfg(test)]` item removed**, and the `tests/` and `examples/` workspace members excluded. Blank cells are zero.

Rows are sorted by **number of crates** that use the variant, then by total mentions — so the variants at the top are the ones hardest to confine to a single layer, and those at the bottom are the easiest.

Caveat: `codegen` and `macros` mentions are inside `quote!` templates. They describe code emitted into the generated cluster handlers, not those crates' own error handling.

## ErrorCode (79 variants)

| variant | bdx | cert | codegen | crypto | dm | dm-core | im | im-core | macros | node | node-core | onboard | pairing | sc | stack | tlv | transport | utils | TOT | crates |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `InvalidData` |  | 36 | 4 | 31 | 31 |  |  | 3 |  | 1 | 6 | 4 | 20 | 15 |  | 16 | 22 | 3 | **192** | 13 |
| `Invalid` | 4 | 17 |  |  | 23 | 1 | 5 | 8 | 3 |  | 4 |  |  | 22 |  | 5 | 30 | 3 | **125** | 12 |
| `BufferTooSmall` |  | 4 |  | 3 | 2 | 2 |  |  |  | 2 | 5 | 2 | 7 | 2 |  |  | 3 | 4 | **36** | 11 |
| `ConstraintError` |  |  |  | 2 | 266 | 4 | 1 | 2 | 3 |  | 6 |  |  | 1 |  | 17 |  |  | **302** | 9 |
| `NotFound` |  | 6 |  |  | 38 |  |  | 2 |  |  | 8 | 1 | 2 | 2 |  | 1 | 5 |  | **65** | 9 |
| `InvalidAction` |  |  | 1 |  | 43 | 1 | 5 | 2 |  |  | 3 |  |  |  | 2 |  |  |  | **57** | 7 |
| `Failure` |  |  | 1 |  | 17 |  |  | 7 |  |  | 1 | 6 |  |  |  |  | 3 |  | **35** | 6 |
| `NoSpace` |  |  |  | 1 | 9 |  | 7 |  |  |  |  |  | 1 |  |  |  | 4 | 6 | **28** | 6 |
| `Busy` |  |  |  |  | 2 |  |  | 2 |  | 1 | 2 | 1 |  | 2 |  |  |  |  | **10** | 6 |
| `ResourceExhausted` |  |  |  |  | 47 |  | 2 | 2 |  |  | 17 |  |  |  |  |  | 9 |  | **77** | 5 |
| `InvalidCommand` |  |  |  |  | 43 |  |  | 2 |  |  | 4 |  |  | 2 |  |  |  |  | **51** | 4 |
| `AttributeNotFound` |  |  | 11 |  | 26 | 4 |  | 2 |  |  |  |  |  |  |  |  |  |  | **43** | 4 |
| `CommandNotFound` |  |  | 6 |  | 24 | 3 |  | 2 |  |  |  |  |  |  |  |  |  |  | **35** | 4 |
| `NoSession` |  |  |  |  |  |  |  |  |  | 1 |  | 2 |  | 4 |  |  | 14 |  | **21** | 4 |
| `InvalidState` |  |  |  |  | 4 |  |  |  |  |  | 1 |  |  | 1 |  |  | 10 |  | **16** | 4 |
| `InvalidOpcode` | 1 |  |  |  |  |  | 1 |  |  |  |  |  |  | 7 |  |  | 5 |  | **14** | 4 |
| `FailSafeRequired` |  |  |  |  | 1 |  |  | 2 |  | 1 | 2 |  |  |  |  |  |  |  | **6** | 4 |
| `NoNetworkInterface` |  |  |  |  | 6 |  |  |  |  |  |  |  |  | 1 |  |  | 20 |  | **27** | 3 |
| `UnsupportedAccess` |  |  |  |  | 14 |  |  | 2 |  |  | 1 |  |  |  |  |  |  |  | **17** | 3 |
| `EndpointNotFound` |  |  |  |  | 2 | 6 |  | 2 |  |  |  |  |  |  |  |  |  |  | **10** | 3 |
| `EventNotFound` |  |  | 2 |  |  | 1 |  | 2 |  |  |  |  |  |  |  |  |  |  | **5** | 3 |
| `InvalidProto` | 1 |  |  |  |  |  | 2 |  |  |  |  |  |  | 2 |  |  |  |  | **5** | 3 |
| `TLVTypeMismatch` |  |  |  |  |  |  |  |  | 2 |  |  |  |  |  |  | 30 |  |  | **32** | 2 |
| `TxTimeout` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 12 | 1 | **13** | 2 |
| `InvalidInState` |  |  |  |  | 7 |  |  | 2 |  |  |  |  |  |  |  |  |  |  | **9** | 2 |
| `GennCommInvalidAuthentication` |  |  |  |  | 3 |  |  |  |  |  | 4 |  |  |  |  |  |  |  | **7** | 2 |
| `BtpError` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 4 | 2 | **6** | 2 |
| `TruncatedPacket` | 2 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 3 | **5** | 2 |
| `InvalidDataType` |  |  |  |  | 2 |  |  | 2 |  |  |  |  |  |  |  |  |  |  | **4** | 2 |
| `InvalidSignature` |  | 2 |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 2 |  | **4** | 2 |
| `NocInvalidFabricIndex` |  |  |  |  | 3 |  |  |  |  |  | 1 |  |  |  |  |  |  |  | **4** | 2 |
| `ClusterNotFound` |  |  |  |  |  | 1 |  | 2 |  |  |  |  |  |  |  |  |  |  | **3** | 2 |
| `DataVersionMismatch` |  |  |  |  |  | 1 |  | 2 |  |  |  |  |  |  |  |  |  |  | **3** | 2 |
| `DynamicConstraintError` |  |  |  |  | 1 |  |  | 2 |  |  |  |  |  |  |  |  |  |  | **3** | 2 |
| `NocFabricConflict` |  |  |  |  | 1 |  |  |  |  |  | 2 |  |  |  |  |  |  |  | **3** | 2 |
| `NocInvalidNoc` |  |  |  |  | 1 |  |  |  |  |  | 2 |  |  |  |  |  |  |  | **3** | 2 |
| `NocInvalidPublicKey` |  |  |  |  | 1 |  |  |  |  |  | 2 |  |  |  |  |  |  |  | **3** | 2 |
| `StdIoError` |  | 1 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 2 | **3** | 2 |
| `AlreadyExists` |  |  |  |  | 1 |  |  | 1 |  |  |  |  |  |  |  |  |  |  | **2** | 2 |
| `NocFabricTableFull` |  |  |  |  | 1 |  |  |  |  |  | 1 |  |  |  |  |  |  |  | **2** | 2 |
| `NocInvalidAdminSubject` |  |  |  |  | 1 |  |  |  |  |  | 1 |  |  |  |  |  |  |  | **2** | 2 |
| `NocMissingCsr` |  |  |  |  | 1 |  |  |  |  |  | 1 |  |  |  |  |  |  |  | **2** | 2 |
| `RxTimeout` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 1 | 1 | **2** | 2 |
| `CdInvalidFormat` |  | 12 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **12** | 1 |
| `DBusError` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 6 | **6** | 1 |
| `NoSpaceSessions` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 6 |  | **6** | 1 |
| `CdInvalidProductId` |  | 5 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **5** | 1 |
| `CdInvalidVendorId` |  | 5 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **5** | 1 |
| `Duplicate` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 5 |  | **5** | 1 |
| `MdnsError` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 5 |  | **5** | 1 |
| `CdSigningKeyNotFound` |  | 3 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **3** | 1 |
| `NoExchange` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 3 |  | **3** | 1 |
| `NoMemory` |  |  |  |  |  |  |  |  |  | 3 |  |  |  |  |  |  |  |  | **3** | 1 |
| `NoSpaceExchanges` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 3 |  | **3** | 1 |
| `InvalidTime` |  | 2 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **2** | 1 |
| `InvalidTransportType` |  |  |  |  |  |  |  | 2 |  |  |  |  |  |  |  |  |  |  | **2** | 1 |
| `NeedsTimedInteraction` |  |  |  |  |  |  |  | 2 |  |  |  |  |  |  |  |  |  |  | **2** | 1 |
| `NocLabelConflict` |  |  |  |  | 2 |  |  |  |  |  |  |  |  |  |  |  |  |  | **2** | 1 |
| `NodeNotFound` |  |  |  |  |  |  |  | 2 |  |  |  |  |  |  |  |  |  |  | **2** | 1 |
| `CdInvalidPaa` |  | 1 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **1** | 1 |
| `CdInvalidSignature` |  | 1 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **1** | 1 |
| `InvalidArgument` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 1 |  | **1** | 1 |
| `InvalidAuthKey` |  | 1 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **1** | 1 |
| `NoFabricId` |  | 1 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **1** | 1 |
| `NoNodeId` |  | 1 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **1** | 1 |
| `NoSharedTrustRoots` |  |  |  |  |  |  |  |  |  |  |  |  |  | 1 |  |  |  |  | **1** | 1 |
| `RwLock` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 1 | **1** | 1 |
| `SysTimeFail` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 1 | **1** | 1 |
| `Utf8Fail` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | 1 | **1** | 1 |
| `AttributeIsCustom` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `InvalidAAD` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `InvalidKeyLength` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `InvalidPeerAddr` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `NoCommand` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `NoEndpoint` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `NoHandler` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `NoTagFound` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `PacketPoolExhaust` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| `TLVNotFound` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | **0** |  |
| **TOTAL** | **8** | **98** | **25** | **37** | **623** | **24** | **23** | **59** | **8** | **9** | **74** | **16** | **30** | **62** | **2** | **69** | **167** | **34** | | |

### Unused in production code (10)

Candidates for deletion — referenced only in tests, comments, or not at all.

`AttributeIsCustom`, `InvalidAAD`, `InvalidKeyLength`, `InvalidPeerAddr`, `NoCommand`, `NoEndpoint`, `NoHandler`, `NoTagFound`, `PacketPoolExhaust`, `TLVNotFound`

## ImStatusCode (35 variants)

| variant | dm | dm-core | im | im-core | transport | TOT | crates |
|---|---|---|---|---|---|---|---|
| `Success` | 5 |  | 5 | 4 | 7 | **21** | 4 |
| `UnsupportedAccess` | 1 | 2 | 4 | 1 |  | **8** | 4 |
| `UnsupportedAttribute` |  | 2 | 3 | 1 |  | **6** | 3 |
| `UnsupportedCluster` |  | 2 | 3 | 1 |  | **6** | 3 |
| `UnsupportedEndpoint` |  | 2 | 2 | 1 |  | **5** | 3 |
| `Failure` |  |  | 1 | 2 | 1 | **4** | 3 |
| `UnsupportedCommand` |  | 2 | 1 | 1 |  | **4** | 3 |
| `ResourceExhausted` | 1 |  | 1 | 1 |  | **3** | 3 |
| `InvalidAction` |  |  | 5 | 1 |  | **6** | 2 |
| `ConstraintError` | 3 |  |  | 1 |  | **4** | 2 |
| `Busy` |  |  | 2 | 1 |  | **3** | 2 |
| `NeedsTimedInteraction` |  |  | 2 | 1 |  | **3** | 2 |
| `NotFound` | 2 |  |  | 1 |  | **3** | 2 |
| `UnsupportedEvent` |  |  | 2 | 1 |  | **3** | 2 |
| `UnsupportedNode` |  |  | 2 | 1 |  | **3** | 2 |
| `UnsupportedRead` |  | 2 | 1 |  |  | **3** | 2 |
| `UnsupportedWrite` |  | 2 | 1 |  |  | **3** | 2 |
| `DataVersionMismatch` |  | 1 |  | 1 |  | **2** | 2 |
| `AlreadyExists` |  |  |  | 1 |  | **1** | 1 |
| `DynamicConstraintError` |  |  |  | 1 |  | **1** | 1 |
| `FailSafeRequired` |  |  |  | 1 |  | **1** | 1 |
| `InvalidCommand` |  |  |  | 1 |  | **1** | 1 |
| `InvalidDataType` |  |  |  | 1 |  | **1** | 1 |
| `InvalidInState` |  |  |  | 1 |  | **1** | 1 |
| `InvalidSubscription` |  |  | 1 |  |  | **1** | 1 |
| `InvalidTransportType` |  |  |  | 1 |  | **1** | 1 |
| `TimedRequestMisMatch` |  |  | 1 |  |  | **1** | 1 |
| `Timeout` |  |  | 1 |  |  | **1** | 1 |
| `AccessRestricted` |  |  |  |  |  | **0** |  |
| `MaintenanceRequired` |  |  |  |  |  | **0** |  |
| `NoCommandResponse` |  |  |  |  |  | **0** |  |
| `NoUpstreamSubscription` |  |  |  |  |  | **0** |  |
| `PathsExhausted` |  |  |  |  |  | **0** |  |
| `TermsAndConditionsChanged` |  |  |  |  |  | **0** |  |
| `UnreportableAttribute` |  |  |  |  |  | **0** |  |
| **TOTAL** | **12** | **15** | **38** | **27** | **8** | | |

### Unused in production code (7)

Spec-defined, so deletion is not an option — but nothing emits these today.

`AccessRestricted`, `MaintenanceRequired`, `NoCommandResponse`, `NoUpstreamSubscription`, `PathsExhausted`, `TermsAndConditionsChanged`, `UnreportableAttribute`

# Appendix B - Error conversion records

## `rs-matter-utils`

13 variants become 5, split across **two** error types rather than one crate-wide
enum. The governing rule for keeping a variant: some function **in this crate** must
be able to produce it. Everything else was present solely because a
`From<ForeignError> for Error` impl lived here for the convenience of crates above.

The split follows the usage boundary. `BufferError` covers `storage::WriteBuf` and
`storage::ReadBuf` — two halves of one abstraction, used together on the same byte
stream by nearly every crate. `Base38Error` covers the base38 codec, which is
independent of the buffers and has a single consumer, `rs-matter-pairing`.
Separating it also allows more precise names than a shared enum could carry: the
old `InvalidData` becomes `InvalidCharacter` and `InvalidLength`.

Because that one consumer is so contained, `Base38Error` needs **no bridge at all**.
`qr.rs` converts it explicitly where it decodes the payload body. `BufferError`
still has one, since `storage` is used by nearly every crate.

| Current `ErrorCode` | usages | New code | Note |
|---|---|---|---|
| NoSpace | 6 | `BufferErrorCode::BufferTooSmall` | Merged. All 6 are `WriteBuf` (`load`, `reserve`, `shrink`, `expand`, `prepend_with`, `append_with`) and are the same event as the existing `BufferTooSmall` sites: a fixed-capacity buffer could not take the data. The "TLV writer ran out of room, so chunk" reading belongs to `TlvError`, which `rs-matter-tlv` derives from this variant. |
| BufferTooSmall | 4 | `BufferErrorCode::BufferTooSmall` / `Base38ErrorCode::OutputTooSmall` | Split by owner. `ReadBuf::load` and `write_split!` are buffer failures; base38's two sites are the caller's output `String`/`Vec` refusing the result, hence the clearer name. |
| TruncatedPacket | 3 | `BufferErrorCode::UnexpectedEof` | Renamed. `ReadBuf` is a generic byte reader; "packet" is a transport word that leaked down. |
| InvalidData | 3 | `Base38ErrorCode::InvalidCharacter` / `InvalidLength` | Split. base38 is the only producer: two sites reject a byte outside the alphabet, one rejects a chunk whose length cannot encode whole bytes. |
| Invalid | 3 | *removed* | `WriteBuf::reserve`'s "buffer not pristine" is caller misuse → `debug_assert!`, no variant. The `From<TryFromSliceError>` and `From<TryFromPrimitiveError>` cases leave with their impls (see below). |
| DBusError | 6 | *removed* | No producer here. The `zbus_proxies` tree stays in this crate, but the proxies return `zbus::Result` and no utils signature ever mentions this code. Needed by `transport` (mDNS, BlueZ) and `dm` (NetworkManager, wpa_supplicant). |
| BtpError | 2 | *removed* | No producer here. Only reachable via `From<bluer::Error>`, whose sole consumer is the BTP backend in `transport`. |
| StdIoError | 2 | *removed* | No producer here. Needed by `transport`, `cert`, `dm`, `node`. |
| TxTimeout | 1 | *removed* | No producer here — every producer is in `transport`. Present only because `Error::is_peer_unresponsive()` lives here; that method moves to `TransportError` too. |
| RxTimeout | 1 | *removed* | As `TxTimeout`. |
| RwLock | 1 | *removed* | No producer here, and **no producer anywhere in the workspace** — every `.lock()` is either async or `.unwrap()`ed in a test. Add it to a crate error only when a real `?` site appears. |
| SysTimeFail | 1 | *removed* | As `RwLock` — no in-tree producer at all. |
| Utf8Fail | 1 | *removed* | No producer here. Reachable only via `From<Utf8Error>`; nothing in the workspace matches on it. |

Resulting types, both wrapped as `Error2<_>` (`BufferError`, `Base38Error`), each
with a bridge to the legacy `Error`:

```rust
pub enum BufferErrorCode {
    /// A fixed-capacity buffer could not accept the data.
    BufferTooSmall,
    /// A read ran past the end of the input.
    UnexpectedEof,
}

pub enum Base38ErrorCode {
    /// A character outside the base38 alphabet was encountered while decoding.
    InvalidCharacter,
    /// A base38 chunk had a length that cannot encode a whole number of bytes.
    InvalidLength,
    /// The caller-supplied output container could not fit the result.
    OutputTooSmall,
}
```

`WriteBuf` alone would have yielded a one-variant error type, so it shares
`BufferError` with `ReadBuf` instead; the read/write distinction that matters is
already carried by `BufferTooSmall` (destination undersized) versus
`UnexpectedEof` (source exhausted).

### Supporting changes

- `Error2<T>` — the generic replacement for `Error`, parameterised over the code
  type — `BufferError = Error2<BufferErrorCode>`, and so on. Renamed to `Error` once the legacy
  type is deleted.
- `MatterError` — a blanket-implemented marker trait collecting the bounds a code
  type must satisfy (`Copy + Debug`, plus `defmt::Format` under the `defmt`
  feature), so the six `Error2` impls carry one bound instead of a repeated list.
- `WriteBuf` and `ReadBuf` now return `BufferError`, and base38 returns
  `Base38Error`. Only `BufferError` carries a `From<_> for Error` bridge, to keep
  the many unconverted `storage` callers compiling; it goes when they are converted.
  `Base38Error` has no bridge — its sole consumer converts at the call site, which
  is already the final shape.

Two things in this crate deliberately still named the legacy `Error`, because
converting them breaks a dependent that had not had its turn yet:

- `WriteBuf::append_with_buf` takes a caller-supplied callback that fills a byte
  slice. That callback can fail for reasons utils knows nothing about, so the right signature is a free generic `E` with no bound, since the method only propagates the callback's error and never produces one of its own. Pinning it to `BufferError`
  would force `sc` and `dm` to funnel foreign errors through a utils variant.
- Done in step 9: the `write_split!` macro raised `BufferErrorCode::BufferTooSmall`,
  but widened the result to the legacy `Error`, for its callers in `transport`'s
  mDNS code. It returns `BufferError`.

## `rs-matter-tlv` and `rs-matter-macros`

One error type covers both crates: `TlvError`. `rs-matter-macros` needs none of
its own - it only generates code that lands in other crates, and that code names
tlv's type, reached through `rs_matter_tlv::__private`.

`Error` and `ErrorCode` are gone from both crates. What remains is the bridge in
`rs-matter-tlv/src/error.rs`, which lets unconverted crates keep using `?`; it
goes when the last of them is converted. Each `TlvErrorCode` has the numeric value
of the legacy `ErrorCode` it maps to, so the bridge compiles to nothing. This
needed one more legacy code, `ErrorCode::TLVUnexpectedNull`, which is reported as
`CONSTRAINT_ERROR`.

### The codes

| Code | Means |
|---|---|
| `Malformed` | The bytes are not valid TLV. A bad control byte, a value shorter than its declared type needs, a UTF-8 string that is not valid UTF-8. |
| `TypeMismatch` | The element is fine, but it is not the type the caller asked for - reading a `u8` from an element holding a string, or a tag that is not a context tag. |
| `NotFound` | A required element or context tag is missing. |
| `InvalidValue` | Right type, unacceptable value - an unknown enum discriminant or bitflag, or zero where a `NonZero` was expected. |
| `CapacityExceeded` | The decoded data did not fit in the destination - too many array items, a string longer than the buffer. |
| `UnexpectedNull` | The value is the reserved "null" marker somewhere null is not allowed. |
| `NoSpace` | The TLV writer ran out of room. Not a failure to report - the interaction model watches for it to decide that a long response must be split into chunks. |

Seven codes replace the five that were in use, because the old ones did not line
up one-to-one. `TLVTypeMismatch` alone was doing three unrelated jobs: wrong
type, bad bytes, and missing element. `ConstraintError` covered both "the buffer
is full" and "this value is the null marker". `Invalid` covered a wrong type and
an out-of-range value.

### Callbacks keep the caller's error

A few methods take a callback supplied by the caller. Their failures are not TLV
failures - in `rs-matter-sc` the callback encrypts a CASE Sigma3 message, in
`rs-matter-dm` it generates a certificate signing request - and tlv only passes
them along. These are generic over the caller's error rather than forcing it into
a `TlvError`:

- `WriteBuf::append_with_buf` and `TLVBuilder::with` - no bound, since their
  bodies never produce an error of their own
- `TLVWrite::str_cb` / `utf8_cb`, and `TLVBuilder::with_some`, `with_some_if`,
  `with_non_null`, `with_non_null_if` - bounded `E: From<TlvError>`, because
  their bodies do TLV work that has to fold into the caller's error

The bound is what will require whatever `rs-matter-dm-core` ends up using as its
error to implement `From<TlvError>`.

### Converting a dependent crate

A crate that has not been converted keeps reporting the shared `Error`. Where it
calls TLV the two meet, and the conversion goes at that boundary rather than
spreading `TlvError` through the crate. In order of preference:

1. **Let the closure carry the caller's error.** If a closure does TLV work *and*
   something else, give it the outer function's error type and let `?` widen the
   TLV calls into it. No wrapper, nothing lost. `supported_wi_fi_bands` in
   `rs-matter-dm/src/clusters/net_comm.rs` is the worked example.
2. **Wrap the whole expression, not each arm.** `Ok(match … { … })` with `?` on
   each builder call inside, rather than converting arm by arm - see
   `parts_list` in `rs-matter-dm/src/clusters/desc.rs`.
3. **Change a helper's parameter instead of every call.**
   `AudioAvStreamHandler::validate` takes `Result<T, TlvError>` and returns
   `Result<T, Error>`, which fixed six call sites at once.
4. **Give the crate's own error a `From<TlvError>`** and `?` keeps working
   untouched - see `NetworksError` in `rs-matter-node-core`.
5. **Otherwise `Ok(expr?)`**, or `.map_err(Into::into)` where `?` does not fit -
   a match arm or a `return`.

Note that the `Ok(expr?)` and `.map_err(Into::into)` wrappers are not free. Even
where the conversion of the error compiles to nothing, each of them copies the
`Ok` value - often a builder of several words - from one `Result` into another,
and at `opt-level = "z"` that copy stays. On thumbv7em they account for about
1.4 KB of flash in this step. They go away when a function returns the same error
type as the call it forwards. So when a crate is converted, a function whose only
failures are TLV failures should return `TlvError` rather than wrap it - for
example the request accessors of `rs-matter-im-core`, such as
`ReadReq::attr_requests`.

Where an API forces a closure's error type and the closure needs to report
something that type cannot express, carry the fact out of band rather than
flattening it. `HandoverNetworks::to_tlv` in `rs-matter-node-core` does this for
a store read that fails, and `EventWriter` in `rs-matter-im` does it for an event
larger than the whole ring buffer - in both cases the error is logged before the
information is lost.

## `rs-matter-crypto`

The crate raised three legacy codes: `InvalidData` (35 times), `BufferTooSmall`
(3) and `NoSpace` (1). Three codes replace them. Each has the value of the legacy
code in the last column, so the bridge to `Error` compiles to nothing.

| Code | Means | Legacy code |
|---|---|---|
| `InvalidInput` | An input cannot be used: wrong length, not a valid key, point, scalar or signature encoding, or a message that fails authenticated decryption. | `InvalidData` |
| `NoMemory` | The backend could not allocate memory. | `NoMemory` |
| `BufferTooSmall` | A buffer supplied by the caller is too small: for an encrypted message and its tag, or for a CSR. | `BufferTooSmall` |

How the failures were sorted:

- Keys, points, scalars, signatures and ciphertexts can come from a peer or from
  storage, so a failure to use them is `InvalidInput`, never a panic. This
  includes the errors that mbedtls reports from deep inside a computation: its
  scalar multiplication, ECDSA and ECDH check their keys and points, and
  `merr_check!` reports `MBEDTLS_ERR_ECP_INVALID_KEY` as `InvalidInput`.
- All backends reject the same inputs on import: a scalar that is not below the
  group order, and a secret key that is also zero. A computation on a peer's
  point can give the point at infinity, which has no canonical form; writing it
  is `InvalidInput` too.
- A failure on a length fixed by a type or a constant (the HKDF and PBKDF2
  output, the CCM key and nonce) is an `unwrap!`. The mbedtls and openssl
  backends already panicked on any other error of their libraries, in
  `merr_check!` and `openssl_check!`.
- Any mbedtls module can allocate, also behind the pointers of a context that
  lives in place. `merr_check!` reports every `*_ALLOC_FAILED` code as
  `NoMemory`, and the contexts on the stack are freed on every path.
- openssl still panics when it cannot allocate: its error stack has no reason
  code for that which works across OpenSSL versions, and it runs only on hosts.
- RustCrypto no longer allocates. In Rust, a failed allocation stops the program
  rather than returning an error, so the CSR is written from a fixed template
  rather than with `x509-cert`, whose types need the heap. All backends use the
  template, with the key's `pub_key` and `sign`, so mbedtls and openssl no longer
  need their X.509 writers either.
- No code was left for other backend failures, as nothing produces one.

How callers answer:

- In the IM, an input that cannot be used is answered per command, in the
  handler: `INVALID_COMMAND` for AddTrustedRootCertificate, the `InvalidNOC` or
  `InvalidPublicKey` NOCResponse for AddNOC, the `PAKEParameterError` cluster
  status for OpenCommissioningWindow. Not with `INVALID_ACTION`, which is for a
  request that cannot be parsed. `NoMemory` is answered `RESOURCE_EXHAUSTED`.
- In CASE and PASE, any failure is answered `INVALID_PARAMETER`, as CHIP does.
- A message that fails decryption is dropped without an answer, as nothing can
  be sent safely.

## `rs-matter-pairing`

The crate raised `InvalidData` (22 times), `BufferTooSmall` (7), `NotFound` (2)
and `NoSpace` (1). Two codes are left, as no caller needs more: the node prints
its codes, and a commissioner turns any parse failure into "not a valid code".
CHIP reports a wrong check digit apart (`CHIP_ERROR_INTEGRITY_CHECK_FAILED`),
but nothing in CHIP acts on it, so here it is logged where it happens.

| Code | Means | Legacy code |
|---|---|---|
| `InvalidInput` | Not a valid onboarding payload, manual pairing code or verifier: a wrong prefix, character, length or check digit, or a field out of range. Also a payload too long for an NDEF short record. | `InvalidData` |
| `BufferTooSmall` | A buffer supplied by the caller is too small. | `BufferTooSmall` |

Finding no QR code in a camera frame is not an error, so `QrLuma::scan` returns
an `Option` rather than `NotFound`.

## `rs-matter-cert`

The crate raised 16 legacy codes, 96 times. Ten codes are left, chosen by what
two kinds of caller need:

- On the device (CASE, AddNOC, AddTrustedRootCertificate), any failure ends the
  same way, with `INVALID_PARAMETER`, the `InvalidNOC` NOCResponse or
  `INVALID_COMMAND`. Only `NoMemory` is answered differently, as it is not the
  peer's fault.
- A commissioner verifying the attestation of a device reports why it failed. In
  CHIP, the verifier maps each step to an `AttestationVerificationResult`, e.g.
  `kDacFormatInvalid`, `kPaiSignatureInvalid`, `kPaaNotFound` or
  `kCertificationDeclarationInvalidVendorId`. The verifier knows which object it
  checks at each step, so the codes say only what happened.

| Code | Means | Legacy code |
|---|---|---|
| `InvalidFormat` | A certificate, a CSR or a certification declaration cannot be decoded, or breaks the format that Matter requires for it, e.g. the basic constraints or the key usage for its place in the chain. CHIP's "format invalid". | `InvalidData` |
| `WrongIssuer` | The certificate was not issued by the one given as its issuer: their key identifiers differ. CHIP's "authority not found". | `InvalidAuthKey` |
| `InvalidSignature` | A signature does not verify. | `InvalidSignature` |
| `OutsideValidityPeriod` | The certificate has expired, or is not valid yet. CHIP's verifier reports both as "expired". | `InvalidTime` |
| `NotFound` | What was looked up is not there: a PAA in a trust store, the key that signed a certification declaration, or an attribute of a certificate. | `NotFound` |
| `VendorIdMismatch` | A vendor ID does not match, e.g. the one of a certification declaration. | `CdInvalidVendorId` |
| `ProductIdMismatch` | A product ID does not match, e.g. the ones of a certification declaration. | `CdInvalidProductId` |
| `PaaNotAuthorized` | The certification declaration does not authorize the PAA. | `CdInvalidPaa` |
| `BufferTooSmall` | A buffer supplied by the caller is too small. | `BufferTooSmall` |
| `NoMemory` | The crypto backend could not allocate memory. | `NoMemory` |

Each code has the value of the legacy code in the last column, so the bridge
compiles to nothing. A TLV error converts to `InvalidFormat`, or to
`BufferTooSmall` for `NoSpace`; a crypto error to `InvalidFormat`, `NoMemory` or
`BufferTooSmall`.

`FileAttestationTrustStore::from_directory` skips the files it cannot use, so
reading the directory is its only failure, and it returns a `std::io::Error`.

## `rs-matter-im-core`

Outside of TLV, the crate raises errors only where a client reads a peer's
response. On the server side, `rs-matter-im` calls the request accessors and
handles their `TlvError` itself. So there is one error type, `ImError`, with two
codes:

| Code | Means | Legacy code |
|---|---|---|
| `Status(ImStatusCode)` | The peer answered with this status. Never `Success`, which is not an error. | `to_error_code()` of the status, or `Failure` |
| `InvalidResponse` | The response cannot be decoded, or lacks what was asked for. | `InvalidData` |

`InvalidResponse` fits in a value that `ImStatusCode` leaves unused, so the code
is one byte; a test checks this. As `Status` carries a payload, the codes cannot
take the values of the legacy codes, so unlike the crates below, the bridge to
`Error` does not compile to nothing. It is not on a hot path.

### What returns what

- `TlvError`: the request accessors (`ReadReq`, `SubscribeReq`, `InvReq`,
  `WriteReq`, `ReportDataReq`), `StatusResp::write`, `SubscribeResp::write` and
  the request builders. Their only failures are TLV failures, so they return
  `TlvError` rather than wrap it. Removing the wrappers from the accessors alone
  saved 208 bytes of `.text` in `bloat-check` (x86_64).
- `ImError`: the response helpers `ReportDataResp::attrs`, `WriteResp::statuses`,
  `InvokeResp::responses` and `statuses`, and `cmd_response`, which decodes the
  single response of an Invoke for the response handles that `codegen`
  generates.
- `Option`: `GenericPath::not_wildcard`, as a wildcard path is an answer, not a
  failure.

`From<TlvError> for ImError` gives `InvalidResponse` for every code and logs the
`TlvErrorCode` with `debug!`: no caller can act on why a peer's response could
not be decoded, and with `alloc` and `backtrace` the `TlvError` is kept as the
source. `NoSpace` comes only from the TLV writer, so it reaches `ImError` only if
a caller did not handle an error while building a request. That is a bug: the
`From` logs it with `warn!` and has a `debug_assert!`. Do not use the `From` for
an error of the request side.

A peer's status is kept as it is, rather than mapped to the nearest legacy code,
so a caller can tell e.g. `UnsupportedRead` from `Failure`. A `Success` given in
place of data is an `InvalidResponse`: it leaves the data out. Where `Success` is
a valid answer, e.g. for a write, the callers handle it before. Before this step,
that case was `Failure`, and an attribute value that could not be decoded in
`read_attr` surfaced its TLV code; through the bridge both are now
`InvalidData`.

The closures of `CmdDataBuilder::data` and `AttrDataBuilder::data` return a
generic `E` with no bound, like `TLVBuilder::with`, as the methods produce no
error of their own. A closure written as `Ok(x?)` or `x.map_err(Into::into)` no
longer compiles, as nothing fixes `E`; it returns the TLV call instead.

### `ImClient`

`ImClient` is implemented outside of this crate (in `rs-matter-transport`), and
its implementations fail for reasons `im-core` cannot express: timeouts, a
session that is gone. So the trait has an associated `type Error: From<ImError>`.
`transport` sets it to `ImClientError`, which has the codes of `ImError`, and those of
`TransportError`. The chunk traits (`ImReadChunk`,
`ImInvokeChunk`, `ImWriteHandle`) have the same associated `Error`, which
`ImClient` ties to its own. Their `response()` returns it too, not `ImError`: the
implementations first get the received message from the exchange, which can fail
for reasons of the exchange.

The helpers `read_attr`, `read_attr_with`, `write_attr`, `invoke_cmd` and
`complete_invoke`, and the `<Cluster>ClientView` that `codegen` generates, return
the client's error. They create errors of their own, a malformed response or the
peer's status, as an `ImError`, hence the bound. It is `From<ImError>` only, not
also `From<TlvError>`: this generic code meets a TLV error only when it decodes a
response, which is an `InvalidResponse`, and without the bound a `?` cannot pass
such an error on as a `TlvError` by mistake. A TLV error raised while building a
request is the implementor's to handle, and the implementor knows its own error
type.

`From<ImError> for ImClientError` keeps the `Status` of the peer. Generic code
only passes the error along, and the application, which knows the concrete type,
is the one that branches on e.g. `UnsupportedAttribute`.

### The bridge

`src/error.rs` holds everything that names the legacy `Error` or `ErrorCode`:
`From<ErrorCode> for ImStatusErrorCode` (how `im` and `dm` turn a handler's
error into a status), `ImStatusCode::to_error_code()` (used by the bridges of
`dm-core` and `transport`), and `From<ImErrorCode> for ErrorCode`, from
which `error_type!` makes `From<ImError> for Error`. They have to live here, as
`rs-matter-utils` cannot see `ImStatusCode`.

The module is private: `rs-matter-im` glob-re-exports this crate, and a public
`error` module would clash with its own `error` import. `ImError` and
`ImErrorCode` are re-exported at the root.

### Done in step 7c

This was left by this step, and done in step 7c. The build closures of
`ImClient` (and of `Exchange::group_invoke_with` in `transport`) returned the
legacy `Error`. They should return `TlvError`, as they
only build the request. But they could not until the builders that `codegen`
generates for the cluster structs returned `TlvError` too. Both were done in
step 7c; see its record.

## `rs-matter-dm-core`

The crate has one error, `DmError`, for the methods of `Handler` that answer a
path of a request: `read`, `write` and `invoke`. The IM turns each of their
errors into a status in its reply, except `TlvNoSpace`, on which it splits the
reply into chunks (`rs-matter-im/src/invoker.rs`). So `DmError` holds exactly
those two kinds of outcome: TLV codes and statuses.

### The codes

```rust
pub enum DmErrorCode {
    // The TLV codes, first and in the order of `TlvErrorCode`
    TlvMalformed,
    TlvTypeMismatch,
    TlvNotFound,
    TlvInvalidValue,
    TlvCapacityExceeded,
    TlvUnexpectedNull,
    /// The TLV writer ran out of room: the IM splits the reply into chunks.
    TlvNoSpace,
    /// A failure to report to the peer as this status. Never `Success`.
    Status(ImStatusCode),
    /// The session of the transaction no longer exists. Since step 8c.
    NoTransaction,
    /// The status 0x02 of the cluster, and so on up to 0x10. Since step 13.
    ClusterSpecific02,
    // ...
    ClusterSpecific10,
}
```

The code is one byte, and each `Tlv` variant has the same byte as its
`TlvErrorCode`, so `From<TlvError> for DmError` compiles to nothing. Both depend
on the order of the variants; see "Code values". A test checks both. The `Tlv`
prefix keeps the TLV codes apart from codes that `DmError` may get of its own.

Every TLV code is kept, rather than collapsed into one `Tlv` code, because a
collapse is a compare at every `?` where a handler passes on a TLV error, and
there are many. Collapsing the TLV codes in the bridge from `TlvErrorCode` to
the legacy `ErrorCode` (which, like this conversion, costs nothing while each
code keeps its value) made `bloat-check` bigger:

| Collapse into | thumbv7em `.text` | x86_64 `.text` |
|---|---|---|
| Two groups: `NoSpace`, and the rest | +2,060 bytes (+0.7%) | +2,544 bytes (+0.3%) |
| Three groups: `NoSpace`, `InvalidValue` with `CapacityExceeded`, and the rest | +8,848 bytes (+3.1%) | +11,696 bytes (+1.5%) |

Keeping the codes also lets the IM log the exact TLV code where it turns the
error into a status, and keeps `TlvCapacityExceeded` apart from
`Status(ConstraintError)`. With the legacy codes these two have the same value,
and `ConstraintError` is what a handler returns at the end of a list, so a TLV
error while a list item is read ends the list early. The IM fixes this when it
acts on `DmError` itself (see "Left for later").

The module is `src/error.rs`, and it is private, like the one of
`rs-matter-im-core`. `DmError`, `DmErrorCode`, `ImStatusCode` and
`ImStatusErrorCode` are re-exported at the root. The two status types are there
for the macros that `dm-core` exports, which are expanded in other crates, and
for any code that creates a `DmErrorCode::Status`.

### What returns what

- `DmError`: `read`, `write` and `invoke` of `Handler` and `AsyncHandler`, and
  the helpers that fail with a status: `AttrDetails::check_dataver` and
  `AttrDetails::cluster`, `Cluster::read` (the global attributes),
  `ArrayAttributeWrite::new`, and the `TryFrom` impls that turn an id into an
  attribute, command or event id (from `attribute_enum!`, `command_enum!` and
  `event_enum!`, and their copies that `codegen` generates for each cluster).
- `TlvError`: the helpers that only write or read TLV: `Reply`, `ReadReply` and
  `InvokeReply`, and `ArrayAttributeRead::new`.
- The legacy `Error`: what is left for later steps (see "Left for later").

Each failure that had a legacy code became the status that the code was
reported as, so no status sent to a peer changed: e.g. `AttributeNotFound`
became `Status(UnsupportedAttribute)`, `ClusterNotFound`
`Status(UnsupportedCluster)`, `EndpointNotFound` `Status(UnsupportedEndpoint)`.

### How the error of a handler gets to the IM

A read of an attribute goes through code in three crates. For the `OnTime`
attribute of the On/Off cluster:

1. The IM calls `Handler::read`, a trait of `dm-core`
   (`rs-matter-dm-core/src/handler.rs`).
2. `codegen` generates, for each cluster, an implementation of `Handler`: the
   `read` of `HandlerAdaptor<T>` in `rs-matter-dm-clusters` (for On/Off, in
   `clusters_generated/on_off.rs` under the build's `OUT_DIR`). It finds the
   attribute and calls the method for it, `on_time`, of a trait that `codegen`
   also generates for each cluster, `ClusterHandler`.
3. `rs-matter-dm` implements `ClusterHandler`: here `OnOffHandler::on_time`, in
   `rs-matter-dm/src/clusters/app/on_off.rs`.

The error goes back the other way:

```rust
// rs-matter-dm-core
pub trait Handler {
    fn read(&self, ctx: impl ReadContext, reply: impl ReadReply) -> Result<(), DmError>;
}

// generated into rs-matter-dm-clusters
pub trait ClusterHandler {
    fn on_time(&self, ctx: impl ReadContext) -> Result<u16, Error>; // legacy until the `dm` step
}

impl<T: ClusterHandler> Handler for HandlerAdaptor<T> {
    fn read(&self, ctx: impl ReadContext, reply: impl ReadReply) -> Result<(), DmError> {
        match AttributeId::try_from(ctx.attr().attr_id)? { // DmError: no conversion
            AttributeId::OnTime => {
                let attr_read_result = self.0.on_time(&ctx);
                // `attr_read_result?`: the legacy `Error` into `DmError`, the bridge
                // the outer `?`: `TlvError` into `DmError`, free
                Ok(Reply::set(writer, attr_read_result?)?)
            }
            // ...
        }
    }
}
```

The order of the steps cannot avoid the bridge on `attr_read_result?`. It makes
sure that the crates a crate calls into are converted first. But `dm-core` does
not call into `rs-matter-dm`: it defines `Handler`, and `rs-matter-dm`, which
depends on `dm-core`, fills it in. So the errors that `rs-matter-dm` creates
pass through `dm-core`'s signature while `rs-matter-dm` still uses the legacy
`Error`. In the `dm` step, `ClusterHandler` and the handlers in `rs-matter-dm`
return `DmError`, and the bridge goes.

An error type associated with `Handler`, like the one of `ImClient`, would only
help during this transition: at the end every handler returns `DmError`, and
the IM acts on `DmError`. `ImClient` keeps its associated type because its
implementations fail for reasons that `im-core` cannot express; a handler does
not.

### Errors of other crates

`DmError` is enough as long as every error of a handler ends as a reply split
into chunks or a status sent to the peer. That is how the IM treated them in
this step: no error of a handler ended the interaction or went anywhere else. The CHIP SDK
works the same way: an attribute or a command handler ends with a status, and
an error that is not a status becomes `FAILURE`. If a handler ever needs to
report something else, it becomes a code of `DmError`'s own, after `Status`.
There is one since step 8c, `NoTransaction`. See "When the session of a request is
gone".

So the errors that a handler gets from other crates (storage, the fabrics,
PASE, crypto, cert, the network controller) become a `DmError` with a status,
at the `?` where the handler gets them, either through a `From` impl that picks
the status and logs the original error, or in the handler where the spec asks
for a particular status. A handler that acts on such an error does so before
converting it, e.g. `noc.rs` turns a label conflict from the fabrics into the
`NocLabelConflict` status. These conversions are few and off the hot path, so
unlike the one from `TlvError` they may cost a few bytes.

Rust allows `impl From<X> for DmError` only in `dm-core` or in the crate that
defines `X`:

| Error of | Depends on `dm-core`? | Where `From<..> for DmError` lives |
|---|---|---|
| `node-core`, `sc`, `transport`, `im`, `node` | yes | in that crate, written at its step |
| `crypto` | no, but `dm-core` depends on `crypto` | in `dm-core` |
| `cert`, `bdx` | no, and `dm-core` does not depend on them | nowhere: the handler converts with `.map_err(..)` |

For `cert` that fits anyway: a device answers a bad certificate with a status
that depends on the command (see the `cert` record), so the handler picks it.

### Which status, for the IM

Since the `im` step (12), the IM acts on `DmError`. It picks the status of a TLV
error by where it happened, as "Where errors are handled" asks, and by its
code. The rules come from the Matter specification (1.6.1, Interaction Model
chapter):

- "Invoke Execution": "If a mandatory data field is missing, or incoming data
  cannot be mapped to the expected data type for a field", the status SHALL be
  `INVALID_COMMAND`. "If a data field violates expected constraints", it SHOULD
  be `CONSTRAINT_ERROR`.
- "Write Path Data Process": a value that is "not within the constraints" SHALL
  get `CONSTRAINT_ERROR`.

An enum value that the enumeration does not define is a constraint violation,
not a value of the wrong type: the specification calls an undefined value of an
enumeration reserved (Introduction chapter), the enumeration constraint `all`
allows only the defined values (Data Model chapter, "Enumeration Data Type
Constraints"), and the status table describes `CONSTRAINT_ERROR` as "out of
range error or set to a reserved value". The same holds for undefined bits of a
bitmap.

| Path | TLV code | Status before | Status |
|---|---|---|---|
| `invoke` | `TlvMalformed`, `TlvTypeMismatch` | `FAILURE` | `INVALID_COMMAND`: cannot be mapped to the data type |
| `invoke` | `TlvNotFound` | `NOT_FOUND` | `INVALID_COMMAND`: a mandatory field is missing |
| `invoke` | `TlvUnexpectedNull` | `CONSTRAINT_ERROR` | `INVALID_COMMAND`: null cannot be mapped to a type that is not nullable |
| `invoke` | `TlvInvalidValue` | `FAILURE` | `CONSTRAINT_ERROR`: e.g. an undefined enum value or bitmap bit |
| `invoke` | `TlvCapacityExceeded` | `CONSTRAINT_ERROR` | `CONSTRAINT_ERROR`: a string or list longer than its bound |
| `write` | any but `TlvNoSpace` | by code, as above | `CONSTRAINT_ERROR` |
| `read` | any but `TlvNoSpace` | by code, as above | `FAILURE`: a read decodes only stored data, and the TLV writer raises only `NoSpace` |

For `write`, `TestCluster.yaml` expects `CONSTRAINT_ERROR` for each invalid
value it writes: an integer out of range, the null value of a nullable type, an
enum or bitmap value that is not defined, a string that is too long.

`TlvCapacityExceeded` is a constraint violation only when the capacity of the
container that a field is decoded into is the bound that the specification
sets for the field. If a handler stores less than the specification allows, a
longer value is valid, and the handler should check it and answer with the
status it means, e.g. `RESOURCE_EXHAUSTED`.

The CHIP SDK does not follow one rule for undefined enum values. Its generated
command dispatcher (`IMClusterCommandHandler.cpp`) answers every failure to
decode a command with `InvalidCommand`, but an undefined enum value is not a
decode failure there: it decodes as `kUnknownEnumValue`, and each cluster's
handler picks the status. 21 of its checks answer `InvalidCommand` (16 of them
in Color Control, whose specification uses `INVALID_COMMAND` for other cases,
such as a rate of zero), and 24 answer `ConstraintError`, mostly in the newer
clusters. A cluster specification can also ask for another status for a field,
e.g. Operational Credentials answers an invalid `CertificateType` with
`INVALID_COMMAND`. Such a handler converts the `TlvError` of the field itself.

One step of `TestCluster.yaml`, "Send a command with a vendor_id and invalid
enum", expects `FAILURE`. In CHIP that comes from encoding the response with
`kUnknownEnumValue` in it, not from these rules, so `handle_test_enums_request`
in `unit_testing.rs` has to give it.

### The bridges

- The legacy `ErrorCode` starts at `InvalidData = 2`, so that the TLV codes,
  which have the values of their legacy codes, do not take the values of
  `Success` and `Failure` (see "Code values").
- `From<Error> for DmError` (gone since step 13), for the handlers in `rs-matter-dm` until
  step 8c, and after it for the code that they call: the legacy `NoSpace` gives `TlvNoSpace`, so that the IM still splits the
  reply into chunks, and every other legacy code the status it is reported as
  (`From<ErrorCode> for ImStatusErrorCode`). It uses `Error::convert`, which
  `rs-matter-utils` got for this: like `Error2::convert`, it keeps the legacy
  error as the source with `alloc` and `backtrace`, and its places with
  `error-location`.
- `From<DmError> for Error`, which `error_type!` makes from
  `From<DmErrorCode> for ErrorCode`, for the code that still uses the legacy
  `Error`. The IM uses it in its three calls of the handler
  (`rs-matter-im/src/invoker.rs`), so that nothing else in the IM changes.

Against `main` (90e078a2), `bloat-check` with this step is 464 bytes bigger in
`.text` on thumbv7em (and 60 bytes in `.rodata`), and 416 bytes smaller on
x86_64 (and 384 bigger in `.rodata`). Most of this is the compiler inlining
differently: several handler functions grew or shrank by 5 to 10 KB each. The
code that the bridges add is small, and goes with them:

| New code (thumbv7em) | Bytes | Goes in |
|---|---|---|
| The IM turns the `DmError` of a handler back into the legacy `Error` | 192 | the `im` step (12) |
| `From<Error> for DmError` | 24, plus a call in each attribute and command arm of the generated `read`, `write` and `invoke` | the calls in step 8c, the impl in the `dm` step (13) |

### Left for later

- Done in step 7c: the struct builders that `codegen` generates, and the
  build closures of `ImClient`, returned the legacy `Error`. They return
  `TlvError`.
- Done in step 12: the IM acts on `DmError`. It splits a reply into chunks on
  `TlvNoSpace`, takes only `Status(ConstraintError)` as the end of a list, and
  picks the status of a TLV error as in "Which status, for the IM".
- Done in step 12: `EventEmitter::emit_event` (`handler.rs`) and the generated
  `emit_for` and `emit` (`codegen/src/idl/event.rs`) returned the legacy `Error`.
  Not only TLV failures, as this entry first said: an event may not fit in the
  ring buffer. So they return the new `EventError`.
- Done in step 8c: `Handler::run`, `Handler::lifecycle` and
  `HandlerContext::broadcast_lifecycle` returned the legacy `Error`. See
  "`lifecycle` and `run`".
- `KvBlobStore` and `Persist` (`persist.rs`) still use the legacy `Error`. Their
  errors come from storage, not from a request. `KvBlobStore` is implemented
  outside `dm-core` (in `rs-matter-node`, `rs-matter-im`, `rs-matter-dm` and the
  tests), so it needs an error type that those implementations can fill in:
  step 7d. This entry first said it would be an associated `Error`, like that
  of `ImClient`. That does not work, as `KvBlobStoreAccess` passes a
  `&mut dyn KvBlobStore`; see the step 7d record, where it became
  `PersistError`.
- Done in step 11: `GroupMembership::is_member` (`groups.rs`) returned the legacy
  `Error`. It returns `DmError`, as the handlers are the ones who ask.
- Done in step 8c: the `ClusterHandler` traits that `codegen` generates for each
  cluster, and the handlers in `rs-matter-dm` that implement them, return
  `DmError`, and `handle_test_enums_request` returns `FAILURE` itself (see
  "Which status, for the IM"). `From<Error> for DmError` stays for the code that
  the handlers call, until that is converted.

## A status that is not `Success` (step 7b)

Before this step, `ImErrorCode::Status` and `DmErrorCode::Status` held an
`ImStatusCode`, and their docs said "never `Success`". Nothing checked this:
code could create `DmErrorCode::Status(ImStatusCode::Success)`, an error that
says nothing failed. The step split the failures out of `ImStatusCode`, so that
the errors can only hold a failure.

### The types

```rust
/// Every status except `Success`. Each value is the status's wire value.
#[repr(u8)]
pub enum ImStatusErrorCode {
    Failure = 1,
    InvalidSubscription = 0x7D,
    // ... every other status
}

/// A status, as sent in a reply.
pub enum ImStatusCode {
    Success,
    Error(ImStatusErrorCode),
}
```

- The codes are listed once, in `ImStatusErrorCode`.
- `ImErrorCode::Status` and `DmErrorCode::Status` hold an `ImStatusErrorCode`.
  So do all the other places that only ever hold a failure, e.g. the `Err` of
  the access checks and of the path expansion in `rs-matter-im`, and the `Err`
  of the public `ReportDataHandler::handle_report` (a `DmError` since step 13).
- `ImStatusCode` is used only where a status may be `Success`: the structs
  that are sent or received (`Status`, `StatusResp`, `AttrStatus`,
  `CmdStatus`, `EventStatus`) and the functions that fill them, such as
  `send_status` and `AttrDetails::status`. A failure becomes an
  `ImStatusCode` with `.into()` where it is sent.
- The conversions between the two:
  - `From<ImStatusErrorCode> for ImStatusCode`;
  - `ImStatusCode::error()`, which returns `None` for `Success`;
  - `ImStatusCode::result()` and `From<Result<(), ImStatusErrorCode>>`, for
    code that wants `?` or `map_err`;
  - `ImStatusCode::to_u8()`, the wire value.
- `From<ImStatusErrorCode> for ImError` (made with `error_from!`) turns a
  peer's failure into an `ImError`. Step 13 replaced it with `Status::result`,
  which also keeps the status of the cluster. `ImError::for_status` stays, for
  a status that comes in place of data, where `Success` is an `InvalidResponse`.
- The bridges to and from the legacy `ErrorCode` moved to
  `ImStatusErrorCode`: `From<ErrorCode> for ImStatusErrorCode` and
  `ImStatusErrorCode::to_error_code()`, which returns an `ErrorCode` for every
  failure. `From<ErrorCode> for ImStatusCode` and `From<Error> for
  ImStatusCode` were removed, as nothing used them after the move.

`Result<(), ImStatusErrorCode>` was considered in place of `ImStatusCode`, and
not used. `ToTLV` and `FromTLV` are defined in `rs-matter-tlv`, and `Result`
in `core`, so `im-core` cannot implement the TLV traits for that `Result` (the
orphan rule). `result()` gives the same methods where code needs them.

### `Success` has no fixed byte in memory

`ImStatusCode` cannot have `#[repr(u8)]`: with it, the `Error` variant needs a
second byte. Without it, the compiler picks the byte of `Success`, and today it
picks `0x02`, the first byte after `Failure` that no `ImStatusErrorCode` uses.
So `ToTLV` writes `Success` as `0`, and `FromTLV` reads `0` as `Success`. Safe
code cannot see the `0x02`: `ImStatusCode` has no `as u8` cast, as it has a
variant with data, so the only way to the number is `to_u8()` or the TLV impls.

This is also why `DmErrorCode` holds `ImStatusErrorCode` and not
`ImStatusCode`: the byte `0x02` of `Success` would push the TLV codes of
`DmErrorCode` to other values, and converting a `TlvError` into a `DmError`
would then cost code at every `?` (see "Code values").

### Pass a closure to `map_err`

With `error-location`, a `From` made by `error_type!` or `error_from!` records
the place it is called from. Passed as `map_err(ImError::from)` or
`map_err(Into::into)`, that place is inside `map_err` in `core`, not the
caller's line. In a closure, `map_err(|err| -> ImError { err.into() })`, or
with `?`, it is the caller's line. A closure that calls `ImError::from(err)`
does not work: clippy's `redundant_closure` asks to replace it with
`ImError::from`. Three such calls in `im-core/src/client.rs` were fixed in this
step.

### Flash

`bloat-check`, against the commit before the step: thumbv7em `.text` -488
bytes (286,480 to 285,992), `.rodata` -56; x86_64 `.text` -96, `.rodata` -280.

The new shape itself costs nothing: most statuses that are sent are constants,
so the compiler maps `Success` to `0` at compile time. Almost all of the
saving comes from `#[inline(never)]` on `From<ErrorCode> for
ImStatusErrorCode`. The compiler had copied its `match`, a jump table of about
140 bytes, into some of its callers (`path_status` and `HandlerInvoker`) while
keeping the function for the others. Its callers handle errors, so the cost of
the call does not matter. Putting `#[inline(never)]` on every conversion that
`error_from!` makes was also measured, and saved only 20 bytes: the
conversions at the `?` of a handler only return their input, and the compiler
removes those calls anyway.

### How it was done

The step changed every crate that names a status: 126 uses of a failure in
the library code and 130 in the tests. So that each commit builds and passes
the tests, the first commit added temporary consts such as
`ImStatusCode::Busy` (`ImStatusCode::Error(ImStatusErrorCode::Busy)`), one
commit per crate moved its uses to `ImStatusErrorCode`, and the last commit
removed the consts.

### Left for later

- `IMError` in `node-core/src/failsafe.rs` holds an `ImStatusErrorCode`, but
  nothing in the workspace uses it: the `node-core` step can remove it.
- Done in step 9: `transport/src/proto/im.rs` turned a peer's status into the
  legacy `Error` with `to_error_code()`. It keeps the status.
- The `responses` iterators in `im-core` (`attr.rs` and `invoke.rs`) still
  pass `ImError::from` to `map_err` (see "Pass a closure to `map_err`").

## The struct builders and the closures that build TLV (step 7c)

### What changed

`codegen` generates a builder for each struct of a cluster. A builder writes
the struct as TLV: one method per field, then `end`. Before this step, these
builders returned the legacy `Error`, although writing TLV can only fail with a
`TlvError`. They now return `TlvError`.

Two kinds of closures use these builders, and only write TLV. They now return
`TlvError` too:

- The closures that build the request of an `ImClient` method, e.g. the
  closure given to `invoke_with`, to `Exchange::group_invoke_with`, or to a
  command method of a generated cluster client.
- The closures that write the data of an event, given to
  `EventEmitter::emit_event`, `OwnEventEmitter::emit_own_event`, and the
  generated `emit_for` and `emit` of each event. The methods themselves still
  return the legacy `Error`, because storing an event can also fail for other
  reasons (see "Left for later" in the `dm-core` record).

### The cost: a wrap at the end of many handlers

Many cluster handlers return the legacy `Error` and end on a builder call:

```rust
fn read_foo<P: TLVBuilderParent>(..) -> Result<P, Error> {
    builder.field(1)?.end()          // before: `end` returned `Error`
}
```

Now `end` returns a `TlvError`. A `?` converts an error in the middle of a
function, but the last expression must already have the right type. So these
handlers now end with `Ok(builder.field(1)?.end()?)`. This step added about
220 such wraps, nearly all in `rs-matter-dm`. They stay when the handlers move
to `DmError` in step 8c, because a `TlvError` still has to be converted into a
`DmError` there.

A wrap costs a few bytes of flash, as the value is copied from one `Result`
into another. But the builders no longer convert each of their TLV calls into
the legacy `Error`, which saves more. In `bloat-check` on thumbv7em, the change
to the builders shrank `.text` by about 900 bytes.

Where a closure or a helper function only writes TLV, it was changed to
return `TlvError` rather than given a wrap, e.g. `acl_entry_read_into` in
`acl.rs` and `write_energy` in `elec_energy_meas.rs`.

### How it was done

Three commits, each building and passing the tests on its own:

1. The struct builders return `TlvError`, and the handlers that end on a
   builder call get the wrap. The `ImClient` and event closures got a wrap
   for now, as their bounds still asked for the legacy `Error`.
2. The `ImClient` closures return `TlvError`, and their wraps go.
3. The event closures return `TlvError`, and their wraps go.

## `KvBlobStore` and `Persist` (step 7d)

### The codes

`PersistError`, with `PersistErrorCode`, in `dm-core`. It is the error of
`KvBlobStore`, and of `Persist` storing or loading a value as TLV:

| Code | Value | Legacy code | Means | Returned by |
|---|---|---|---|---|
| `NoSpace` | 26 | `ResourceExhausted` | The storage has no room for the value. | `KvBlobStore::store` |
| `BufferTooSmall` | 12 | `BufferTooSmall` | The value is larger than the buffer it is stored from or loaded into. | `KvBlobStore::load`, `Persist::store_tlv` |
| `Io` | 48 | `StdIoError` | The storage failed to read, write or remove, for any other reason. | any `KvBlobStore` method |
| `InvalidValue` | 2 | `InvalidData` | The value cannot be encoded or decoded as TLV. | `Persist::store_tlv`, `Persist::load_tlv` |

A `KvBlobStore` returns only the first three. `InvalidValue` is in the same
error because `Persist` and `KvBlobStore` are coupled, and a second error for
one code is not worth it.

The enum is `#[repr(u8)]` and each code has the value of the legacy code it
maps to, so that the bridge to the legacy `Error` compiles to nothing. A test
checks the values, as for `TlvErrorCode`.

`NoSpace` maps to the legacy `ResourceExhausted`, not to the legacy `NoSpace`.
The IM does not report a legacy `NoSpace` from a cluster handler as a status:
in a read it splits the reply into chunks, and in an invoke it returns the
error from `handle` and drops the exchange without a reply. A strict `Persist`
in a command handler, e.g. `store_registrations` in `lit.rs`, would have
dropped the exchange on a full storage. As `ResourceExhausted`, the command
answers `RESOURCE_EXHAUSTED`.

No caller branches on the code. A `Persist` that is not strict logs the error
and ignores it. A strict one passes the error up, and its caller passes it on.
So the codes only need to tell a developer reading a log what to fix:

- `BufferTooSmall`: increase `KV_BUF_SIZE`, or store less under the key.
- `NoSpace`: make the storage larger.
- `Io`: look at the storage itself. With `alloc` and `backtrace`, the error of
  the implementation is kept as the source.
- `InvalidValue`: the stored value is of another format, e.g. written by other
  firmware. With `alloc` and `backtrace`, the `TlvError` is kept as the source.

A failure that the storage detects itself, e.g. a bad checksum or a truncated
file, is `Io`.

`PersistError` is one fixed type, not an associated `Error` of `KvBlobStore`.
`KvBlobStoreAccess::access` passes a `&mut dyn KvBlobStore`, and a `dyn` must
name its associated types, so the type would be fixed anyway.

### Converting the old errors

| Where | Old | New |
|---|---|---|
| `DirKvBlobStore::load`, `FileKvBlobStore::load`: the value is larger than `buf` | `BufferTooSmall` | `BufferTooSmall` |
| A `?` on a `std::io::Error` in `DirKvBlobStore` and `FileKvBlobStore` | `StdIoError` | `Io`, through `From<std::io::Error> for PersistError` |
| The test store in `persist.rs`: `load` of a value larger than `buf` | `NoSpace` | `BufferTooSmall`. The old code was the wrong one |
| The test store in `persist.rs`: `store` with `fail_store` set | `NoSpace` | `NoSpace` |
| `ReadOnlyStore` in `rs-matter/tests/unreadable_persistence.rs` | `StdIoError` | `Io` |
| A `TlvError` in `store_tlv` and `load_tlv` (`error_from!`) | the legacy code of the TLV code | `NoSpace` becomes `BufferTooSmall` (the TLV writer runs out of the buffer of `Persist`); any other becomes `InvalidValue` |

`From<std::io::Error> for PersistError` is written like the one for the legacy
`Error`: with `backtrace` it keeps the `io::Error` as the source, and it is
`track_caller`, so with `error-location` each `?` records its place. It exists
only with `std`, so it costs no flash on embedded targets. Without it, each of
the 11 `?` in the two stores would need a `map_err`, for the same result.

### Which error each method of `Persist` returns

- `store`, `load` and `load_logged` are generic: they return the error of the
  closure they are given, `E`, with `E: From<PersistError>`.
- `store_tlv`, `load_tlv` and `remove` return `PersistError`. The caller's `?`
  converts it. They are not generic because they take no closure: Rust could
  not infer `E` at their call sites that use `?` (about 40).
- The closures given to `store`, `load` and `load_logged`:
  - A closure that only decodes the stored value returns `PersistError`, as
    `load_tlv` does, with `InvalidValue` for a value it cannot use. Its error
    is only logged or matched, so it does not change when its crate is
    converted.
  - Any other closure returns the error of its crate: the legacy `Error` until
    the crate is converted.

### Left for later

- `Persist::run` returns the legacy `Error`. It does nothing, and is called in
  about 45 places. Remove it, or give it `PersistError`, when the crates that
  call it are converted. Done in step 8b: it returns `PersistError`, and so
  does `FabricPersist::run`.

## `rs-matter-node-core` (step 8)

### What the crate does

The crate holds the state of a node and the operations on it. It implements
no cluster: the cluster handlers in `rs-matter-dm` call into it. Its modules
form layers, and a module only uses the ones below it:

| Module | Holds | Uses |
|---|---|---|
| `networks`, `rtc`, `icd` | stored network credentials, the clock, ICD settings | nothing |
| `basic_info` | the Basic Information settings | `session` |
| `fabric`, `acl` | the fabric table, with each fabric's groups, keys and ACL | each other: a fabric holds its ACL |
| `session` | the mode of a session | `fabric` |
| `failsafe` | the commissioning state machine: arm, CSR, `AddNOC`, `UpdateNOC`, disarm | `fabric`, `acl`, `session` |
| `handover` | the import and export of a commissioning handover | `fabric`, `acl`, `basic_info`, `networks` |

### The errors

Before this step, every module returned the legacy `Error`. That made every
module look coupled to every other one. Now each module has an error of its
own, so that a signature says what can fail. For example, `Fabrics::fabric`
returns `FabricError`, so it cannot fail with `InvalidNoc`. An error is
converted only where a module calls a module below it.

| Error | Returned by |
|---|---|
| `FabricError` | `fabric.rs` and `acl.rs` |
| `FailSafeError` | `failsafe.rs` |
| `HandoverError` | `CommissioningHandover::validate` |
| `PersistError` (of `dm-core`) | the functions that only load or store. See "Which error each function returns" |
| `NetworksError` | the `Networks` trait and its helpers. They still use the legacy `Error`, until step 8b |

Each code converts into the legacy code that was raised for the same failure
before this step. So the bridge keeps every status sent to a peer as it was.
It also keeps working every `match` in `rs-matter-dm` on a legacy code. The
exceptions are in "Statuses that change".

#### `FabricErrorCode`

| Code | Legacy code | Raised when |
|---|---|---|
| `NotFound` | `NotFound` | there is no fabric, ACL entry or key set with that index or ID |
| `TableFull` | `ResourceExhausted` | the key sets, the key map, the groups, a group's endpoints, the ACL entries or their subjects are full |
| `FabricTableFull` | `NocFabricTableFull` | `Fabrics::add_with_post_init` finds no free fabric index or slot |
| `InvalidValue` | `ConstraintError` | a group name or fabric label is too long, or an ACL entry has the PASE auth mode |
| `LabelConflict` | `NocLabelConflict` | `update_label`: another fabric has that label |
| `BufferTooSmall` | `BufferTooSmall` | a certificate or VID statement is larger than the fabric's storage for it |
| `NoFabric` | `UnsupportedAccess` | `Accessor::fab_idx` with fabric index 0 |
| `InvalidCert` | `InvalidData` | a `CertError`, e.g. reading the node ID of a NOC in `Fabric::update` |
| `Crypto` | `InvalidData` | a `CryptoError`, e.g. computing the compressed fabric ID |
| `Malformed` | `InvalidData` | a `TlvError`, from an ACL entry given to `add_with_acl` |

#### `FailSafeErrorCode`

| Code | Legacy code | Raised when |
|---|---|---|
| `FailSafeRequired` | `FailSafeRequired` | the fail-safe is not armed |
| `Busy` | `Busy` | arming over CASE while a commissioning window is open, or `arm_resumed` while armed |
| `InvalidAuthentication` | `GennCommInvalidAuthentication` | the session is plain text, or the command needs CASE |
| `ArmedForOtherFabric` | `NocInvalidFabricIndex` | the fail-safe was armed by another fabric |
| `OutOfSequence` | `ConstraintError` | `check_state`: a command out of order, e.g. `AddNOC` twice |
| `MissingCsr` | `NocMissingCsr` | no `CSRRequest` in this fail-safe |
| `InvalidRootCert` | `InvalidCommand` | `add_trusted_root_cert`: the root does not verify, its path length is above 1, or it is too large |
| `InvalidNoc` | `NocInvalidNoc` | the chain does not verify, including a self-signed ICAC |
| `InvalidPublicKey` | `NocInvalidPublicKey` | the key of the NOC is not the key of the CSR |
| `FabricConflict` | `NocFabricConflict` | a fabric with the same ID and root exists, or `UpdateNOC` changes the fabric ID |
| `InvalidAdminSubject` | `NocInvalidAdminSubject` | the `CaseAdminSubject` is neither a node ID nor a CAT |
| `InvalidCert` | `InvalidData` | a `CertError` after the chain verified, e.g. reading the fabric ID of the NOC |
| `Crypto` | `InvalidData` | a `CryptoError`, e.g. generating the key of the CSR, or an IPK of the wrong length |
| `Fabric(FabricErrorCode)` | that of the `FabricErrorCode` | a `FabricError`, kept as it is |

`Fabric` keeps the fabric code. It does not turn every fabric code into one
code. So a fabric that is not found still reaches the peer as `NOT_FOUND`.
`Fabric` is the only variant with data, so `FailSafeErrorCode` stays one byte.
A test checks the size.

#### `HandoverErrorCode`

| Code | Legacy code | Raised when |
|---|---|---|
| `Invalid` | `InvalidData` | the version is not supported, there is no ACL entry, or the country code is not two letters |
| `Malformed` | `InvalidData` | a `TlvError`, e.g. reading the ACL |

Step 11 adds three codes, for suspending and resuming a commissioning.

The node imports a handover itself (`rs-matter-node`). A peer does not send
it in a request. So these codes never become a status.

### Where `rs-matter-dm` acts on the codes

The commissioning commands answer some failures with a status code of their
cluster, in the command's response, and not with an IM status. The handlers
pick these status codes by matching on the legacy code:

- [`noc.rs`](../rs-matter-dm/src/clusters/noc.rs) `NodeOperationalCertStatusMap`:
  the `Noc*` codes become `NodeOperationalCertStatusEnum` values.
- [`gen_comm.rs`](../rs-matter-dm/src/clusters/gen_comm.rs) `CommissioningErrorMap`:
  `Busy`, `NocInvalidFabricIndex`, `GennCommInvalidAuthentication` and
  `FailSafeRequired` become `CommissioningErrorEnum` values.
- `GenCommHandler::check_armed` turns `ArmedForOtherFabric` into
  `InvalidAuthentication`. The fail-safe raises `ArmedForOtherFabric` for every
  command that it checks. For a certificate command, e.g. `UpdateNOC`, the
  right answer is the `NocInvalidFabricIndex` that the bridge gives. For a
  command that only needs the fail-safe armed for its fabric, e.g.
  `CommissioningComplete`, the right answer is `InvalidAuthentication`.

The bridge gives each of them the legacy code that it matches on, so they keep
working. Since step 8c they match on `FailSafeErrorCode` instead.

Two remaps in `rs-matter-dm` were removed, because `Fabrics` now raises the
right code itself:

- `add_noc` turned `ResourceExhausted` from `Fabrics::add` into
  `NocFabricTableFull`. `Fabrics` now raises `FabricTableFull`.
- `noc.rs` turned `Invalid` from `update_label` into `NocLabelConflict`.
  `Fabrics` now raises `LabelConflict`.

### Statuses that change

**These are the only failures that reach a peer with a different status after
this step.** Each comes from turning every code of a `CertError` or a
`CryptoError` into one code:

| Where | Failure | Status before | Status after |
|---|---|---|---|
| `AddNOC`, `UpdateNOC` (`FailSafe::add_noc`, `update_noc`, `check_new_noc`, and `Fabric::update`) | a certificate that already verified has no node ID, fabric ID or public key (`CertErrorCode::NotFound`) | `NOT_FOUND` | `FAILURE` |
| `CSRRequest`, `AddNOC`, `UpdateNOC` | the crypto or cert backend runs out of memory (`NoMemory`) | `RESOURCE_EXHAUSTED` | `FAILURE` |

Both need a certificate that verifies but cannot be read, or a backend that
runs out of memory. So they should not happen in practice. `FAILURE` is also
what the CHIP SDK answers for an error that is not a status.

Two more changes are not statuses. They happen while the node imports a
handover (`rs-matter-node`), not in a request of a peer:

- `Fabrics::add_with_acl` on a full fabric table now fails with
  `NocFabricTableFull`, not `ResourceExhausted`.
- A `TlvError` in an ACL entry given to `add_with_acl` now becomes
  `InvalidData`, not the legacy code of its TLV code.

`key_map_add` keeps its status. It answers a full key map with `FAILURE`, not
`RESOURCE_EXHAUSTED`, because that is what the CHIP SDK answers, and what its
`TestGroupKeyManagementCluster` expects. That choice belongs to the cluster.
So `key_map_add` raises `TableFull`, and the handler in `grp_key_mgmt.rs`
turns it into `FAILURE`.

### Conversions into `DmError`

`From<FabricError> for DmError` and `From<FailSafeError> for DmError` are in
`node-core` (see "Errors of other crates" in the `dm-core` record). Nothing
uses them yet. The handlers of `rs-matter-dm` use them from step 8c.

Each code becomes `DmErrorCode::Status` with the status of its legacy code. So
nothing changes for a peer when the handlers move to `DmError`. The codes that the
commissioning commands answer with a status code of their cluster become
`FAILURE`. The handlers pick the cluster's status code before they convert.

### Which error each function returns

- `PersistError`: the functions that only load or store. These are
  `FabricPersist::store`, `remove` and `store_next_fab_idx`;
  `Fabrics::reset_persist` and `load_persist`;
  `BasicInfoSettings::reset_persist`, `load`, `store_persist` and
  `load_persist`; and `Rtc::reset_persist`, `load_persist` and
  `set_utc_time_persist`. `BasicInfoSettings::load` only decodes a stored
  value, so it returns `PersistError` like the closures of step 7d.
  `Fabrics::load_persist` keeps its `Result`, like the other `load_persist`
  functions, though it can no longer fail.
- The error of the caller, for the functions that take a closure:
  - `Fabric::acl_add_init` and `acl_update_init` return an
    `Init<AclEntry, E>`, with `E: From<FabricError>`.
  - `FailSafe::disarm_with` returns `E`, with `E: From<FailSafeError>`.
  - `CommissioningHandover::with_pending` returns `E`. Its body cannot fail,
    so `E` needs no bound.
- `FabricError`, for `Fabrics::add_with_post_init` and its closure. This
  closure does not take the caller's error. If it did, every `|_| Ok(())`
  given to it would need a type annotation: about 12 of them, in 7 test files.
- The legacy `Error`, for now:
  - `Rtc::set_trusted_time_source` and `set_trusted_time_source_persist`, until
    step 11. They call `EventEmitter::emit_event`, which has its error since the
    `im` step (12).
  - `FabricPersist::run`, as `Persist::run` (see "Left for later" in the step 7d
    record).
  - Everything around `Networks`, until step 8b.

### Other changes in `node-core`

- `IMError` in `failsafe.rs` was removed. Nothing used it.
- `Fabric::is_dest_id` returns `Result<bool, Error>`. Before, it returned
  `NotFound` to mean "no match", and its only caller, `get_by_dest_id`, turned
  every error into "no match".
- `Fabric::update` pushes an ACL entry right after it clears the ACL. That push
  cannot fail, so it is now an `unwrap!`.
- `Fabrics::add_load` returns nothing. It never failed: a fabric that cannot be
  loaded is skipped, its index is kept, and the error is logged. So
  `FailSafe::expire` meets no storage error, and `FailSafeError` needs no code
  for one.
- `FailSafe::validate_certs` raises `InvalidNoc` for a self-signed ICAC. Before,
  it raised `InvalidData`. Its callers turned every error of it into
  `InvalidNoc` anyway, so the status does not change.

### Flash

The largest part is the bridge from `FailSafeError` to the legacy `Error`
(94 bytes). It goes when the bridges are removed.

One lesson for later steps: a generic function is copied for each type it is
called with, and the copy includes all the code inlined into it.
`GenCommHandler::with_armed_failsafe` is generic over the command's
closure, so there are 11 copies of it. At first, each copy held the code that
turns `ArmedForOtherFabric` into `InvalidAuthentication`, and its bridge call.
That cost 300 bytes. Moving that code into `GenCommHandler::check_armed`,
marked `#[inline(never)]`, keeps one copy of it.

### Step 8b: `Networks`

The `Networks` trait was converted in a step of its own. See "`Networks` (step
8b)".

### Left for later

- Done in step 11: `Rtc::set_trusted_time_source` and
  `set_trusted_time_source_persist`. They no longer depend on the error of
  `EventEmitter::emit_event`.
- Done in step 8c: the maps in `noc.rs` and `gen_comm.rs`, and
  `GenCommHandler::check_armed`, match on `FailSafeErrorCode`. The handlers
  convert with the `From` impls into `DmError`.

## `Networks` (step 8b)

### What it is

`Networks` is a trait of `node-core`. It stores the credentials of the Wi-Fi
or Thread networks that the node can join. The Network Commissioning cluster
(`net_comm.rs`) adds, removes and lists networks through it. The wireless
manager (`mgr.rs`) reads them to connect.

There are 7 implementations:

- in `node-core`: `&mut T`, `&mut dyn Networks` and `DummyNetworks`;
- in `rs-matter-dm`: `EthNetwork`, `WirelessNetworks`, `AnyNetworks`, and
  `NotifyingNetworks` in `net_comm.rs`.

Before this step, the methods returned either the legacy `Error` or
`NetworksError`. `NetworksError` was an enum of four failures, plus
`Other(Error)` for everything else. Now every method returns `NetworksError`,
and `NetworksError` is an `error_type!`.

### The closures

`networks`, `creds` and `next_creds` take a closure. They call it with each
network, or with the one network asked for. `HandoverNetworks::for_each` in
`handover.rs` does the same.

The trait is used as `&mut dyn Networks`, so the closure cannot be generic.
Its error would have to be one fixed type for all callers. But the callers
fail with errors that are not about networks. For example, the networks list
read writes TLV, and its `NoSpace` must stay a TLV error, because it makes the
IM split the reply into chunks.

So the closures no longer fail. The closure of `networks` returns
`ControlFlow<()>`: `Continue` to get the next network, `Break` to stop. The
closures of `creds` and `next_creds` are called at most once, so they return
nothing. A caller whose work can fail keeps its error in a variable, and
returns it after the call:

```rust
let mut result = Ok(());

networks.networks(&mut |network_id| {
    result = write_network(network_id);

    if result.is_ok() {
        ControlFlow::Continue(())
    } else {
        ControlFlow::Break(())
    }
})?; // only a `NetworksError` comes out here

result?; // the caller's own error, with its own type
```

Most closures cannot fail, e.g. those that count the networks. They only
return `ControlFlow::Continue(())`, or nothing.

### The codes

| Code | Legacy code | Raised when |
|---|---|---|
| `NetworkIdNotFound` | `NotFound` | no network has that ID |
| `DuplicateNetworkId` | `InvalidData` | a network with that ID exists already |
| `OutOfRange` | `InvalidData` | `reorder` to an index past the end of the list |
| `BoundsExceeded` | `InvalidData` | the list is full |
| `Unsupported` | `InvalidAction` | the store does not support the operation: the credentials are of another network type, or the store cannot change, e.g. `EthNetwork` |
| `InvalidValue` | `InvalidData` | the credentials are too long, a Thread dataset cannot be joined with (malformed, or without a channel, PAN ID, extended PAN ID or network key), or the stored networks cannot be decoded |
| `Persist(PersistErrorCode)` | that of the `PersistErrorCode` | loading, storing or removing the networks failed, or they do not fit in the buffer they are saved into |

The Network Commissioning cluster answers the first four with a status code of
its own, and `InvalidValue` with `OutOfRange`. The function that does this, `networks_failure` in `net_comm.rs`, is
marked `#[inline(never)]`. It is called from a generic function, and would
otherwise be copied once for each command.

`Persist` keeps the storage code, like `FailSafeErrorCode::Fabric` keeps the
fabric code. It is the only variant with data, so the code stays one byte. A
test checks the size.

Networks that do not fit in the buffer they are saved into have no code of
their own. The TLV `NoSpace` of the save becomes `Persist(BufferTooSmall)`,
the code that `Persist::store_tlv` uses for the same failure.

### Statuses that change

| Where | Failure | Status before | Status after |
|---|---|---|---|
| `AddOrUpdateWiFiNetwork`, `AddOrUpdateThreadNetwork` | credentials of the other network type | `FAILURE` | `INVALID_ACTION` |
| `CommissioningComplete` | the networks do not fit in the buffer they are stored from | no status | `FAILURE` |

The first should not happen: the features of the cluster only enable the
commands of its own network type. `EthNetwork` already answered
`INVALID_ACTION`.

The second is a fix. The legacy `NoSpace` made the IM think the reply was
full, so the command got no answer.

### Conversions into `DmError`

`From<NetworksError> for DmError` is in `node-core`. Nothing uses it yet. Each
code becomes the status of its legacy code: `NOT_FOUND` for
`NetworkIdNotFound`, `INVALID_ACTION` for `Unsupported`,
`RESOURCE_EXHAUSTED` for a full storage, and `FAILURE` for the rest.

### Other changes

- `WirelessNetworks::load`, `store` and `stored_net_type` in `rs-matter-dm`
  return `TlvError`, as they only read or write TLV.
- `WirelessNetwork::init_from` and `update` return `NetworksError`.
- `WirelessNetworks::networks` returns nothing, and `next_network` returns a
  `bool`, as their closures no longer fail.
- `Persist::run` and `FabricPersist::run` return `PersistError`. This was
  left for later in step 7d. Only 20 calls had to change, to
  `Ok(persist.run()?)`. The others use `?`.
- `networks_error` in `handover.rs` is gone. `NetworksError` converts with `?`.
- The add, remove, reorder and connect commands in `net_comm.rs` keep their own
  errors apart from the networks' errors. For example, a fail-safe that is not
  armed is still answered `FAILSAFE_REQUIRED`.
- `lifecycle` and `set_interface_enabled` in `net_comm.rs` convert a
  `NetworksError` into the legacy `Error` once, not at each `?`. `Startup` and
  `FailSafeExpiry` share a new function, `reload`, and the factory reset uses
  another, `remove_all`. Both return `NetworksError`, and so does
  `apply_enabled`.

## The cluster handlers (step 8c)

### Why before `transport` and `im`

The `im` step picks the status of a TLV error by where it happened, and by its
code (see "Which status, for the IM"). Many request fields are decoded by the
cluster handlers, and not by the IM. As long as a handler returned the legacy
`Error`, `From<Error> for DmError` had already turned its TLV errors into a
status, e.g. a field of the wrong type into `FAILURE`. So the handlers have to
return `DmError` first.

They can, because what they get their statuses from is converted: TLV, crypto,
storage, the fabrics, the fail-safe and the networks.

### What changed

| Code | Error |
|---|---|
| the per-cluster handler traits and their adaptors (`codegen`), and the handlers in `rs-matter-dm` | `DmError` |
| the hook traits that a handler calls to answer a request, e.g. `ModeSelectHooks`, `GenDiag`, `WifiDiag`, `ThreadDiag`, `NetifDiag`, `TimeZones`, `DiagLogs` | `DmError` |
| `Transaction::with_state`, `accessor` and `peer_node_id`, `Accessor::for_operation` (`rs-matter-node`) | `DmError` |
| the methods of the handlers that only load, store or remove their state | `PersistError` |
| `Handler::lifecycle` and `HandlerContext::broadcast_lifecycle` (`dm-core`) | `DmError` |
| `Handler::run` (`dm-core`) | `RunError` |

Every legacy code in this code became the status that it was reported as
(`From<ErrorCode> for ImStatusErrorCode`). Two new kinds of conversions help:

- `From<ImStatusErrorCode> for DmError`, so that a handler fails with
  `Err(ImStatusErrorCode::ConstraintError.into())`.
- `From<CryptoError>` and `From<PersistError>` for `DmError`, in `dm-core`. Each
  code becomes the status of its legacy code.

`Transaction::with_state` takes a closure with any error type that `DmError`
converts to. Most closures return `DmError`, but those of the commands below
return `CmdError`, and two in the IM still return the legacy `Error`. So
`with_state_ex`, which did the same next to a `with_state` for one error type, is
gone, and so is `GenCommHandler::with_armed_failsafe_ex`. The price is that the
compiler cannot always tell the error type: about ten closures end with
`Ok::<_, DmError>(..)`, as those given to `Matter::with_state` already do.

### `lifecycle` and `run`

These two do not answer a request, so their error types follow from what their
callers can do with an error.

| `LifecycleOp` | What the caller does with an error |
|---|---|
| `Startup`, `FactoryReset` | returns it to the application |
| `FailSafeCommit` | answers `CommissioningComplete` with it |
| `FabricRemoval`, `FailSafeExpiry` | logs it |

`FailSafeCommit` needs a status, and the others take any error. So `lifecycle`
returns `DmError`.

`run` is the background job of a handler. It is not supposed to return: when it
does, with or without an error, the IM ends, and with it the node. The caller
cannot do anything different for one failure than for another. So `RunError` has a
single code, `Failed`. With `alloc` and `backtrace` it keeps the error it was
converted from as its source, and without them the handler logs what failed before
it returns. In `rs-matter-dm`, only the connection manager of a wireless network
(`net_comm.rs`) can fail. A job with nothing left to do awaits
`core::future::pending()`.

### When the session of a request is gone

A session can go away while a handler awaits something, or between the arrival of
a request and its handling: another administrator removes the fabric, the
fail-safe expires and takes the PASE session with it, or the transport closes the
session. The handler notices when it asks for the state of its transaction, e.g.
with `Transaction::with_state`.

Before, `with_state` failed with the legacy `NoSession`, and the IM turned that
into the status `FAILURE`, like any other error of a handler. It put the status
into the reply, and went on with the other paths of the request. Only sending the
reply failed. That ended the exchange, and not the IM or the node. But until then
the node read, wrote or invoked for a peer that was gone.

Now `with_state` fails with `DmErrorCode::NoTransaction`, and the IM ends the
request at once, without a status and without the other paths. Nothing else ends:
the responder logs the error and takes the next exchange, and a failed report of a
subscription is handled as before.

It is a code of its own because the IM acts on it differently. A `Status` is an
answer for the peer, and here there is no peer to answer. And if it were
`Status(Failure)`, the IM could not tell it from a failure of the handler, which
it does have to answer.

Two limits:

- The IM learns it from the handler. A handler that does not need the session, or
  that ignores the error, runs to its end, and so may the next path.
- A legacy `NoSession` converts to `Status(Failure)`, and not to `NoTransaction`.
  It can be about a session with another peer, e.g. one that the handler opened to
  an OTA provider, and then the peer of the request still waits for its answer.

The responder ends the request with `TransportErrorCode::NoSession`.
The tests are in `rs-matter/tests/im/session_gone.rs`.

### The status of a handler

`HandlerInvoker` (`rs-matter-im`) used to turn the `DmError` of a handler into the
legacy `Error`, and that into a status. 12 statuses have no legacy code, e.g.
`TIMEOUT`, and the peer got `FAILURE` for them. Now that the cluster handlers can
fail with any status, the invoker takes the status from the `DmError`. The test is
`rs-matter/tests/im/handler_status.rs`.

The status of a TLV error is picked as in "Which status, for the IM", since step 12.

### Commands answered with a status code of their cluster

`ArmFailSafe`, `CommissioningComplete`, `AddNOC`, `UpdateNOC` and
`UpdateFabricLabel` answer some failures with a status code of their cluster, in
their response. Before this step, they matched on the legacy code after the
failure. But a `DmError` no longer says which failure it was. So these commands
now fail with `CmdError` (`gen_comm.rs`) internally:

```rust
enum CmdError<S> {
    Status(S),      // answer with this status code of the cluster
    Other(DmError), // fail the command
}
```

`From<FailSafeError>` picks the variant, once for each of the two clusters.
`CmdError::status` turns the result into the status code to answer with.

### Statuses that change

| Where | Failure | Status before | Status after |
|---|---|---|---|
| `QueryImage` (OTA Provider) | the file designator that the image registry gives does not fit in the image URI | no status | `RESOURCE_EXHAUSTED` |
| `SignVIDVerificationRequest`, the `Fabrics` attribute | the stored root certificate has no public key | `NOT_FOUND` | `FAILURE` |

The first is a fix: the legacy `NoSpace` made the IM think that the reply was
full. The second should not happen, as the certificates are checked before they
are stored.

### Flash

Against `main` (f4824b05), `bloat-check` is 620 bytes bigger on thumbv7em, and
360 bytes on thumbv6m (`.text`, `.rodata` and `.data` together).

It was 964 and 700 bytes before two changes to `ImStatusErrorCode`, whose values
have gaps. They save about 800 bytes on riscv32imac:

- The conversions from and to the legacy `ErrorCode` share one table,
  `LEGACY_CODES`, instead of a `match` each: about 100 bytes less.
- Its `defmt::Format` is written by hand with `defmt::bitflags!`, where the
  derived one took 376 bytes to find the name of a status: about 240 bytes less.
  The logs show the same names. A status takes 16 bytes in the log instead of one.

Giving the codes of `node-core` and `PersistErrorCode` the values of their
statuses does not help, as most of them become `Failure`. On thumbv7em:

| Codes with the values of their statuses | Change |
|---|---|
| `FabricErrorCode` | -40 |
| `FabricErrorCode` and `FailSafeErrorCode` | -72, and almost nothing together with the two changes above |
| `PersistErrorCode` and `NetworksErrorCode` | +184: `PersistErrorCode` loses its free conversion into the legacy `ErrorCode` |
| All four | +148 |

`#[inline(never)]` on their conversions into `DmErrorCode` changes nothing either.

What is left is spread over many functions. Part of it goes with the legacy
`Error`: the conversions of `DmError` into it, and the second conversion that
`FailSafeError` and `NetworksError` have for it.

### Left for later

- Done in step 9: what the handlers get from a session or an exchange came
  through `From<Error> for DmError`. Only `AddNOC` needs it, when it gives the session its
  fabric, and it maps the `TransportError` to `FAILURE` itself.
- Done in step 10: the same for the commissioning window (`Pase`).
  `map_open_window_err` in `adm_comm.rs` matched on the legacy `Busy`.
- Done in step 11: the same for `Matter` and `GroupMembership::is_member`.
- Done in step 12: the responders and `EventEmitter` returned the legacy `Error`. The
  IM picks the status of a TLV error itself, and returns the error of `transport` for
  `NoTransaction`.
- Done in step 13: the network controllers (`NetCtl`, `NetCtlStatus`,
  `NetCtlError` and their drivers), the code that only the handlers' `run` calls,
  and the client code (`OtaImages`, the OTA requestor, the DCL, NTP and
  Diagnostic Logs clients, the Check-In sender). `From<Error> for RunError` is gone
  with them.

## `rs-matter-transport` (step 9)

### The errors

The crate has two parts that fail in different ways, and no error passes from one
to the other:

- **The networks and mDNS** (`src/network`): UDP, TCP, BTP with its BLE backends, PAFTP
  with its Wi-Fi driver, and the mDNS responders. They return `NetworkError`.
- **The exchanges and the sessions**: everything else. They return
  `TransportError`.

Below the exchanges is the code that encodes and decodes a packet: the headers and
their encryption. It returns `PacketError`.

The IM client (`src/proto/im.rs`) is on top of the exchanges. Its error,
`ImClientError`, has the codes of `ImError`, and those of `TransportError`.

Between the networks and the exchanges is the runner, `TransportRunner`. It moves
packets between them, and handles the errors of both itself: it logs a packet that
cannot be sent or decoded, and drops it. An exchange only notices that the peer
does not answer, as a `TxTimeout` or an `RxTimeout`. So `NetworkError` and
`TransportError` do not convert into each other, and neither do `PacketError` and
`TransportError`.

`TransportRunner::run` returns a `NetworkError`, as it ends only when a network
cannot receive anymore.

### `NetworkError`

| Code | Raised when | Legacy code before |
|---|---|---|
| `NoNetworkInterface` | the network does not serve this kind of address, or there is no Bluetooth adapter | `NoNetworkInterface` |
| `NotFound` | a BLE or Wi-Fi PAF scan does not find the device, or the device is not a Matter one | `NoNetworkInterface` |
| `InvalidData` | a BTP, PAFTP or TCP frame, or an mDNS message, cannot be decoded | `InvalidData`, `Invalid`, `MdnsError` |
| `ResourceExhausted` | no free connection or buffer, or BTP or PAFTP does not take a packet in time | `ResourceExhausted`, `TxTimeout`, `InvalidState` |
| `BufferTooSmall` | a message does not fit in its buffer, or is too long for the network | `BufferTooSmall`, `NoSpace`, `InvalidArgument` |
| `Platform` | the operating system or a daemon reports an error: I/O, D-Bus, Bluetooth, mDNS | `StdIoError`, `DBusError`, `BtpError`, `MdnsError` |

Nothing in rs-matter acts on these codes: the runner and the callers of the mDNS
responders log them. An application can act on two of them when it scans for a
device over BLE: with `NoNetworkInterface` there is nothing to scan with, and with
`NotFound` it can try again. The others are for the log, as a microcontroller has
no source to show what went wrong. All failures of a platform share one code: no
caller can do anything different for D-Bus than for I/O.

With `backtrace`, which the `os` feature turns on, `Platform` keeps the error it
was converted from as its source. The D-Bus, Bluetooth and mDNS daemon backends
all need `os`, so for them it is always there.

An implementation of a network outside of rs-matter raises one of the codes, and
uses `Platform` for an error of its driver.

### `TransportError`

| Code | Raised when | Legacy code before |
|---|---|---|
| `NoSession` | the session is gone, or takes no new exchanges | `NoSession`, `NoExchange` |
| `TxTimeout` | the peer did not acknowledge a message | `TxTimeout` |
| `RxTimeout` | the peer did not reply | `RxTimeout` |
| `NotFound` | mDNS did not find the node; the fabric or the keys of the group do not exist | `NotFound` |
| `ResourceExhausted` | no room for another session or exchange | `NoSpaceSessions`, `NoSpaceExchanges`, `ResourceExhausted` |
| `InvalidState` | the call does not fit the state of the exchange or the session | `InvalidState`, `Invalid` |
| `InvalidMessage` | the message of the peer cannot be decoded, or is not the one expected | `InvalidData`, `Invalid`, `InvalidOpcode`, `TruncatedPacket` |
| `BufferTooSmall` | a message does not fit in its buffer | `BufferTooSmall`, `NoSpace`, `Invalid` |
| `Crypto` | a crypto operation failed that the session or the exchange cannot do without | the codes of `CryptoError` |
| `Persist` | the counter of the group messages could not be stored | the codes of `PersistError` |

What the callers do with them:

- `TxTimeout` and `RxTimeout`: the peer does not answer, so the initiator of a CASE
  session tries its next address. `TransportError::is_peer_unresponsive` tells.
- `NotFound` and `NoSession`: the commissioner tries again.
- `ResourceExhausted`: `initiate_plaintext` evicts a session and tries again.

The other codes are for the log.

`NoSpaceSessions` and `NoSpaceExchanges` are one code now. Both mean that the node
is busy, and a caller can only wait. `NoExchange` was raised in one place outside
of the processing of received messages, for an exchange that went away with its
session.

### No automatic conversions

No other error converts into a `TransportError`: not `TlvError`, `ImError`, `DmError`,
`BufferError`, `CryptoError` or `PersistError`, and not `PacketError` either. With a conversion, a `?` is enough to end the exchange, and
that is often wrong. The `InteractionModel` shows it: most of these errors belong in
its response, as a status, or are to be handled where they happen, e.g. when a
subscription cannot be stored. Without a conversion such a `?` does not compile, and
the author has to decide.

The `im` step (12) picks a status in each of these places: e.g. a request whose
`TimedRequest` flag cannot be decoded is answered with `INVALID_ACTION`.

Within `transport`, some errors do end an exchange, and are converted where they
happen, with `map_err(|e| e.convert(..))`:

- `Crypto`: a session without random numbers or keys, or a message that cannot be
  encrypted, cannot go on. Functions that do nothing but crypto return the
  `CryptoError`, e.g. `derive_group_session_id`.
- `Persist`: in one place, `Exchange::initiate_group`. The message must not be sent
  when its counter cannot be stored, as the counter could be used again after a
  restart.
- `BufferError`: in four places. `Exchange::send`, `Exchange::recv_into` and
  `write_packet` copy or write a payload that may not fit, and `StatusReport::read`
  reads one that may be too short.
- `PacketError`: in one place, `write_packet`, see "`PacketError`".

`TransportError` does not convert into a `DmError` either, see "For the cluster
handlers".

### `PacketError`

| Code | Raised when | Legacy code before |
|---|---|---|
| `Invalid` | the packet is too short, or its header is not valid | `TruncatedPacket`, `Invalid`, `InvalidData` |
| `BufferTooSmall` | the packet does not fit in its buffer | `BufferTooSmall`, `NoSpace` |
| `Crypto` | the packet cannot be encrypted or decrypted | the codes of `CryptoError` |

It is the error of `PacketHdr`, `PlainHdr`, `ProtoHdr` and `privacy::apply`.
`BufferError` converts into it, as reading and writing these headers is all that the
code does. `CryptoError` does not. The functions that only write, e.g.
`PlainHdr::encode` and `sc_write`, return the `BufferError`.

The runner handles it, in both directions: it logs the packet and drops it. The one
exception is `write_packet`, for a message that the transport sends by itself, e.g.
`Busy`. Its callers return a `TransportError`, so it maps the three codes.

### `ImClientError`

| Code | Raised when | Legacy code before |
|---|---|---|
| `InvalidResponse` | the response cannot be decoded, or is not the one expected | `InvalidData` |
| `TransportNoSession`, `TransportTxTimeout` and so on, one for each `TransportErrorCode` | the exchange failed. `TransportBufferTooSmall` also if the request does not fit in its buffer | the one of the `TransportErrorCode` |
| `Status(ImStatusErrorCode)` | the peer answered with this status | the one of the status, or `Failure` if it has none |

It is the error of `ImClient` for `Exchange`, and of `Exchange::group_invoke_with`.
It lives next to them, in `proto/im/error.rs`. Here a status of the Interaction
Model is the error of the call: this node asked, and the peer refused. An
application tells e.g. `UnsupportedAttribute` from `UnsupportedAccess` by it.
`ImClientError::is_peer_unresponsive` covers the two timeouts.

`TransportError`, `ImError` and `TlvError` convert into it, as all three end the
call. So does `ScError`, since step 13. It converts into none of them, nor into a `DmError`. So the client code can use
`?`, and the code that answers requests cannot pick up its errors by mistake.

### Received messages: `RxError`

The runner does tell apart why it does not pass on a received message: it
acknowledges a duplicate again, answers a request with `Busy` when it has no room
for a session, closes a session that has no room for an exchange, and reports the
keys that it tried to the Groupcast test. None of these reach an exchange. So they
are not codes of `TransportError`, but an enum internal to the crate, `RxError`.
Its variant `Packet` holds the `PacketError` of a message that cannot be decoded, and
`Failed` the `TransportError` of one whose processing failed.

It is not an `error_type!`: it is not converted, and it is dropped where it is
matched on.

### `send_with`

`Exchange::send_with` takes a closure that writes the message. The closure fails
with an error of its caller: CASE and PASE compute keys in it, and will return the
error of `rs-matter-sc`. So `send_with` returns any error that `TransportError`
converts to. The price is the same as with `Transaction::with_state`: when the
result of `send_with` is used with `?`, the closure has to name its error, e.g.
`Ok::<_, ImClientError>(..)` in the IM client. A closure that writes TLV cannot use
`TransportError`, as `TlvError` does not convert into it. Those of PASE use the
legacy `Error` until the `sc` step (10).

### For the cluster handlers

Neither `TransportError` nor `ImClientError` converts into a `DmError`. A handler
that talks to another node while it answers a request picks the status for its own
peer. The status of the other node is rarely the right one: when an OTA provider
answers `UNSUPPORTED_ACCESS`, it is not the peer of the handler that lacks access.
It must not be `TlvNoSpace` or `NoTransaction` either. Both are about the request that
the handler answers, and these errors are about a message to another node.

### What changes at run time

No status that rs-matter's own cluster handlers send to a peer changes. Other
changes:

- A packet that cannot be encoded is logged and dropped. Before, it ended the
  transport, and the node with it. It should not happen, as `TxMessage::complete`
  checks the length.
- The IM client reports the status of the peer as it is. Before, a status without
  a legacy code of its own, e.g. `UnsupportedRead`, became `Failure`.
- `AstroMdns` logs a service that could not be registered.

### Other changes

- `write_split!` (`utils`) returns `BufferError`.
- The conversion from `bluer::Error` into the legacy `Error` is gone, and with it
  the `bluer` feature of `rs-matter-utils`.
- `Matter::mdns_services` takes a closure with any error.

### Flash

Against step 8c (b5be2d11), `bloat-check` is 228 bytes bigger on thumbv7em, and 668
bytes on riscv32imac (`.text`, `.rodata` and `.data` together).

`From<TransportError> for Error` takes only 16 bytes, as `TransportErrorCode` holds
no status: the conversion is a small table.

### Left for later

- Errors of a network's receive side still end the transport, as before. Which of
  them should not is a question of its own, and not part of this work.
- `case_setup.rs` still uses the legacy `Error`. It shares one CASE handshake
  between several initiators, and passes on the error of the handshake. Only
  `rs-matter-sc` uses it: step 10 moved it there.
- Done in step 11: `Error::is_peer_unresponsive` is gone.
- Done in step 13: a status of the peer can come with a status code of the cluster,
  which `ImError` and `ImClientError` did not hold.
- `ImClient` keeps the bound `Error: From<ImError>` (see the `im-core` record).
  Only the helpers that return the status of a single path as an error need it, so
  it could be a bound of theirs. But then each generated `<Cluster>Client` trait
  would have to repeat it, and every client needs such a code anyway, as the peer
  can also answer a whole request with a status.
- The traits of `rs-matter-stack`, e.g. `NetStack`, `NetTcp` and `Mdns`, still
  return the legacy `Error`, and convert the `NetworkError`: the `stack` step (14).

## `rs-matter-sc` and `rs-matter-bdx` (step 10)

### What they raised

Production code only.

| Legacy code | `sc` | `bdx` | Raised when | Now |
|---|---|---|---|---|
| `Invalid` | 22 | 4 | the peer refused; its message is not the expected one; its certificate or signature is wrong; an argument is wrong | split, see below |
| `InvalidData` | 17 | | a field of the peer has the wrong length; a key cannot be derived | `InvalidMessage`, `Crypto` |
| `InvalidOpcode`, `InvalidProto` | 9 | 2 | another message was expected | `InvalidMessage`; in `bdx`, the transfer ends with `UnexpectedMessage` |
| `NoSession` | 3 | | the session is gone, or there is none and the node may not open one | `Transport(NoSession)` |
| `Busy`, `InvalidCommand`, `ConstraintError` | 5 | | the commissioning window cannot be opened | `CommWindowError` |
| `TruncatedPacket` | | 2 | a message is too short | `BufferError` |
| `BufferTooSmall` | 2 | | a Check-In does not fit; the encrypted part of Sigma2 is too long | `CryptoError`, `InvalidMessage` |
| `NoSharedTrustRoots` | 1 | | the peer does not know our fabric | `StatusNoSharedTrustRoots` |
| `NoNetworkInterface` | 1 | | TCP was asked for, and the peer does not support it | `TransportNotSupported` |
| `NotFound` | 1 | | mDNS gave no address | `Transport(NotFound)` |
| `InvalidState` | 1 | | the ephemeral key is missing | `unwrap!`, as it is set earlier in the same function |

`Invalid` hid the most. A wrong passcode, a peer that is busy and a malformed
message all gave the same code.

### Who acts on the errors

| Caller | Acts on |
|---|---|
| `establish_case` | the peer does not answer: try its next address |
| `onboard`, for the second phase | the peer does not answer, `NotFound`, `NoSession`, `Busy`: try again |
| An OTA client | the peer does not answer during a transfer: resume it |
| `adm_comm.rs` and `gen_comm.rs` | the window is open already |
| A controller with a user interface | the passcode is wrong; the node has left the fabric |
| The responder (`rs-matter-respond`) | nothing, it logs the error |

`onboard` tried again on `Busy`, but never got it from a CASE handshake:
`status_error` turned the `BUSY` of the peer into `Invalid`. Now it does.

### `CommWindowError`

For `Pase::open_basic_comm_window` and `open_comm_window`. It has nothing to do with
an exchange.

| Code | Raised when | Status |
|---|---|---|
| `Busy` | a window is open already | the cluster status `Busy` |
| `InvalidTimeout` | the timeout is out of range | `INVALID_COMMAND` |
| `InvalidSalt` | the salt does not have 16 to 32 bytes | `CONSTRAINT_ERROR` |
| `Crypto` | the random numbers could not be generated (added in step 11) | `FAILURE` |

It does not convert into `DmError`: a `?` would answer with the general status
`BUSY`, where the spec asks for the one of the cluster. `map_open_window_err` maps
them, and the statuses stay as they were.

`check_comm_window_timeout`, `close_comm_window` and `record_pake_failure` never
fail, so they no longer return a `Result`. Otherwise each of their 9 callers in
other crates would have to map an error that does not exist.

### `ScError`

For the CASE and PASE handshakes, `SecureChannel::handle`, `ExchangeInitiator`,
`mcsp::respond` and `CheckIn::send_to`.

| Code | Raised when | A caller can |
|---|---|---|
| `Transport(TransportErrorCode)` | the exchange failed | try the next address, or again later |
| `StatusBusy` | the peer ended the handshake with `BUSY` | try again later |
| `StatusNoSharedTrustRoots` | the peer does not know our fabric | commission the node again |
| `StatusInvalidParameter` | the peer ended the handshake for any other reason | |
| `NotAuthenticated` | the peer did not prove who it is: wrong passcode, certificate, signature or node ID | ask for the passcode again |
| `InvalidMessage` | the message of the peer cannot be decoded or decrypted, or is not the one expected | |
| `Crypto` | a crypto operation failed | |
| `NoFabric` | the fabric, or its key set, does not exist | |
| `TransportNotSupported` | a session over TCP was asked for, and the peer does not support it | ask for one over UDP |

The codes without an entry in the last column are for the log.

`ScError::is_peer_unresponsive` takes the place of the one of the legacy `Error`.

The statuses have the same form as those of the Interaction Model (step 7b), and
replace `SCStatusCodes`:

```rust
/// The statuses that say a session was not established.
pub enum ScStatusErrorCode {
    NoSharedTrustRoots = 1,
    InvalidParameter = 2,
    Busy = 4,
}

/// A status, as sent in a status report.
pub enum ScStatusCode {
    Success,
    CloseSession,
    Error(ScStatusErrorCode),
}
```

`CloseSession` is not a `ScStatusErrorCode`: its general code is `SUCCESS`, and it never
answers a handshake. So no error can stand for it.

The `Status..` codes are always statuses of the peer, and `report_failure` sends nothing
for them. The status that this node sends follows from the other codes.
`StatusInvalidParameter` also stands for a report with an unknown code or of another
protocol, and for a success that comes too early: the spec calls `INVALID_PARAMETER` the
"generic failure during session establishment". The report itself is in the log.

There is one type for both jobs, and not a `ScError` without `Transport` inside of a
`ScClientError`, like `ImError` and `ImClientError`. Both sides of a handshake drive the
exchange and fail in the same ways, and no other crate needs the errors without the
exchange. The same goes for `BdxError`.

Functions that can fail in one way only return the error of the crate below:

- `CryptoError`: the key derivations and hashes of `casep.rs` and `spake2p.rs`, and
  `CheckIn::generate` and `parse`.
- `PersistError`: `load_persist`, `store_persist` and `reset_persist` of
  `ResumableSessions`.
- `BufferError`: `write` of the two MCSP messages.
- `TransportError`: `acknowledge_and_flush`.

`TransportError`, `TlvError` and `CryptoError` convert into `ScError`, by the test in
"Conversions". Each of them ends the handshake, and one place per handshake answers
the peer. `NoSpace` of `TlvError` becomes `Transport(BufferTooSmall)`, like the
`TransportBufferTooSmall` of `ImClientError`.

`CryptoError` needs a reason, as it does not convert into `TransportError`. Crypto is
what a handshake consists of, and no caller does anything else than end it. Where the
input comes from the peer and there is more to say, the code is set by hand:
`NotAuthenticated` for a wrong passcode, and `InvalidMessage` for a Sigma2 or Sigma3
that cannot be decrypted.

These do not convert, and are mapped by hand:

| Error | Mapped by | Why not a `From` |
|---|---|---|
| `CertError` | `not_authenticated`, twice in `casep.rs` | it is `NotAuthenticated` only for a certificate of the peer, not for one of this node |
| `BufferError` | `no_room`, in 4 places | writing a message of this node is `Transport(BufferTooSmall)`, reading one of the peer is `InvalidMessage` |
| `CryptoError` of a field of the wrong length | `fixed_len_field`, for each such field of a peer's message | a `?` would give `Crypto`, where the message is to blame |
| `FabricError` | not used: `state.fabrics.get(..)` and `ok_or(NoFabric)` | |

`fixed_len_field` is less a mapping than a parser: it takes the bytes of a field, and
returns them with the length that the protocol requires.

`validate_certs` now also returns the node ID and the CAT IDs of the peer. So one
function, `verify_chain`, reads the certificates and returns `CertError`, which is
mapped once. Before, both sides of CASE read the IDs on their own.

`ScError` does not convert into `DmError`, like `TransportError`.

### `BdxError`

| Code | Raised when | A caller can |
|---|---|---|
| `Transport(TransportErrorCode)` | the exchange failed | resume the transfer |
| `Status(BdxStatusErrorCode)` | the peer ended the transfer with this status | try again later on `ResponderBusy`, or start over on `StartOffsetNotSupported` |
| `Aborted(BdxStatusErrorCode)` | this node ended the transfer with this status | |
| `BufferTooSmall` | the staging buffer is empty, or a block is larger than it | |

Before, the status of the peer was only in the log.

`BdxStatusErrorCode` was `BdxStatus`. There is no `BdxStatusCode` with a `Success`, as all
statuses of BDX are failures. `Aborted` has a status of its own, where `ScError` has
none: each place that ends a transfer picks the status, and so can the application, with
`abort(status)`.

`write` and `parse` of the messages return `BufferError`, which does not convert into
`BdxError`. So the compiler found the places where a malformed message ended the
transfer without an answer. `TransportError` does convert. `BdxError` keeps the
`io::Error` impl that `BdxReader` and `BdxWriter` need, and has
`is_peer_unresponsive`.

### What changes for the peer

The spec asks for an answer in most of these cases, and the CHIP SDK gives one:

| Case | Before | Now |
|---|---|---|
| A malformed Sigma1, Sigma2 or Sigma2_Resume, or a malformed PASE message from the initiator | no answer, the peer waited until it timed out | `INVALID_PARAMETER` |
| A PASE initiator gets a status report or no answer, before it has sent Pake3 | it sent `INVALID_PARAMETER` | nothing is sent |
| A malformed BDX message | no answer | `BAD_MESSAGE_CONTENTS` |
| An unknown BDX opcode, or a message of another protocol, during a transfer | no answer | `UNEXPECTED_MESSAGE`, as for one that opens a transfer |
| The storage of an application fails during a BDX transfer | no answer | `TRANSFER_FAILED_UNKNOWN_ERROR` |

For the handshakes, `handle` and `perform` run the handshake in an inner function, and
call `report_failure` with its error, in one place each. It sends nothing for
`Transport(..)`, and nothing when the peer has ended the handshake itself. An
initiator also sends nothing before it has received a message, as the peer does not
know of the handshake yet. A PASE attempt without an open window stays without an
answer, as a certification test expects.

A CASE or PASE responder that refuses the peer now returns the error, rather than
`Ok(())` after the report. So the responder logs it.

For the last row, `BdxReader` and `BdxWriter` have a public `abort(status)`. It does
nothing once the transfer is over. The handlers for OTA images and Diagnostic Logs in
`rs-matter-dm` call it when reading or storing the data fails.

The tests are in `tests/sc_failures.rs`, `tests/bdx.rs` and `tests/diag_logs.rs`.

Two more fixes:

- A resumption ID of the wrong length in a Sigma2 made the initiator panic. It is
  `InvalidMessage` now.
- A success report of another protocol no longer completes a handshake.

### `Send` futures

`ExchangeHandler` still returns the legacy `Error`, so its impl for `SecureChannel`
converts the `ScError`. It is not an `async fn`, but returns
`impl Future<..> + MaybeSend`: with the bound in the signature, the future is checked
to be `Send` there. For an `async fn` the crates above check it, and with the
`send-sync` feature that failed in `rs-matter-stack` ("the type `&&C` does not fulfill
the required lifetime").

### The shared CASE handshake

`CaseSetups` moved from `transport` to `sc` (`case/setup.rs`), and keeps the
`ScErrorCode` of a failed handshake for the initiators that wait for it. `Matter` holds
it rather than `Transport`, and `sc` reaches it through `ScHost::case_setups`. With it,
the `case-responder-only` feature of `rs-matter-transport` is gone. That of `rs-matter`
stays.

### Flash

Against step 9 (a672b5f8), `bloat-check` is 24 bytes smaller on thumbv7em, and 176 bytes
smaller on riscv32imac (`.text`, `.rodata` and `.data` together). The answers to the peer
are included: one `report_failure` takes the place of the code that each step of a
handshake had for it.

`ScErrorCode` and `ImClientErrorCode` take one byte, see "Code values". `bloat-check` sends
no requests, so the second one does not show there. A node that does, with the client calls
of an On/Off switch and of an OTA requestor, is about 1.2 KB smaller with it.

### Left for later

- Done in step 12: `ExchangeHandler` (`rs-matter-respond`) chains handlers with
  different errors. It returns `TransportError`.
- Done in step 13: `DiagLogsReceiver` and `OtaImages` kept the legacy `Error`.
- Done in step 11: `Error::is_peer_unresponsive` is gone.
- The report `BUSY` carries the time to wait. `ScError` does not hold it.

## `rs-matter-node` and `rs-matter-onboard` (step 11)

### What they raised

Production code only.

| Legacy code | `node` | `onboard` | Raised when | Now |
|---|---|---|---|---|
| `Failure` | | 6 | the device refused a request, its CSR or its attestation | `Refused`, `NocRefused`, `Request(InvalidResponse)`, `Attestation` |
| `NoMemory` | 3 | | the RX buffer, which the QR code is printed from, is in use | `PairingErrorCode::BufferTooSmall` |
| `BufferTooSmall` | 3 | 2 | a text or a certificate does not fit | the same code of `PairingError`, `BufferError` and `CommissionError` |
| `InvalidData` | | 5 | a certificate of the fabric does not have the right IDs; the device assigned no fabric index | `CertErrorCode`, `Request(InvalidResponse)` |
| `InvalidData` | 1 | | hex digits are not UTF-8 | `unwrap!`, as it cannot happen |
| `Busy`, `FailSafeRequired` | 2 | | a commissioning cannot be resumed, or there is none to suspend | `HandoverErrorCode::FailSafe` |
| `Cancelled` | | 1 | the caller cancelled | `Cancelled` |

### `rs-matter-node`: no error of its own

`Matter` mostly passes on what the crates below return. An error for the whole type
would hide what each method can fail with, so each returns the error of the crate that
does the work:

| Error | Methods of `Matter` |
|---|---|
| `PersistError` | `startup`, `factory_reset`, `persist_reboot_count`, `persist_operational_hours`, `bump_configuration_version`, `remove_fabric`, `run_persist_resumption` |
| `NetworkError` | `run` |
| `TransportError` | `reset_transport` |
| `PairingError` | `print_standard_qr_text`, `print_standard_qr_code`, `print_standard_nfc_ndef` |
| `CommWindowError` | `open_basic_comm_window` |
| `HandoverError` | `resume_commissioning` |
| the one of the closure, with `E: From<HandoverError>` | `suspend_commissioning` |
| `BufferError` | `write_pics_json` and the other methods of `pics.rs` |
| `DmError` | `GroupMembership::is_member` |
| none | `close_comm_window`, which returns whether there was a window |

The methods of `InteractionModel` that only call these return the same.

An application joins `Matter::run` with tasks that have other errors, such as the
responder. It converts each of them into its own error:

```rust
select(async { Ok(matter.run(..).await?) }, responder.run::<4>()).coalesce()
```

### `HandoverError`

`node-core` introduced it for the envelope only. Suspending and resuming a commissioning
fails in more ways:

| Code | Raised when |
|---|---|
| `FailSafe(FailSafeErrorCode)` | the fail-safe or the fabric table does not accept it: nothing to suspend, another commissioning in progress, or certificates that do not verify |
| `Networks` | the networks cannot be staged, or restored |

`FailSafeError`, `FabricError` and `NetworksError` convert into it: each of them ends the
handover, and no peer waits for an answer. It does not convert into `DmError`.

A regulatory configuration that cannot be stored is only logged, as when a commissioner
sets it.

### `Rtc::set_trusted_time_source`

It returns nothing, and `set_trusted_time_source_persist` returns `PersistError`. A
`MissingTrustedTimeSource` event that cannot be emitted is logged. Before, it ended the
change half way: the time source was gone from memory, but not from storage, and
`SetTrustedTimeSource` or `RemoveFabric` failed. The CHIP SDK logs it too.

### `CommissionError`

For `Commissioner`:

| Code | Raised when | A caller can |
|---|---|---|
| `Session(ScErrorCode)` | the PASE or CASE session could not be established | ask for the passcode again on `NotAuthenticated`, try again later on `StatusBusy` |
| `Request(ImClientErrorCode)` | a request failed, or its response is not valid | try again later |
| `Refused(CommissioningErrorEnum)` | the device refused to arm the fail-safe, or to complete | try again later on `BusyWithOtherAdmin` |
| `NocRefused(NodeOperationalCertStatusEnum)` | the device refused its certificate | tell the user on `TableFull` or `FabricConflict` |
| `Attestation` | the attestation could not be verified | |
| `Cert(CertErrorCode)` | the certificate of the device could not be issued | |
| `Cancelled` | the caller cancelled | |
| `NoFabric`, `BufferTooSmall`, `Crypto` | this node is not set up right | |

Before, all that the device refused was `Failure`, and a wrong passcode was `Invalid`.

`ScError`, `ImClientError`, `TransportError`, `TlvError` and `CertError` convert into it,
by the test in "Conversions". A `TransportError` and a `TlvError` are about a request: the
handshakes have `ScError`, and the requests are written by `ImClient`. `CryptoError` and
`FabricError` do not convert. Each has one place, or two, where it can happen.

`RcacGenerator`, `IcacGenerator` and `NocGenerator` return `CertError`, like
`CertGenerator`, which they use. So they are of use without a `Commissioner`.

### When phase 2 is tried again

`phase2_worth_retrying` tries again when the device does not answer, is not found, is
busy, or has closed the session, as before. It no longer does when:

- the device answers `CommissioningComplete` with the status `NOT_FOUND`. The legacy
  `NotFound` stood for this too, and for a node that mDNS does not find;
- a field is missing in the response, which was the legacy `NotFound` as well.

### Flash

Against step 10 (e7cc729f), `bloat-check` is 28 bytes bigger on thumbv7em, and 184 bytes
on riscv32imac (`.text`, `.rodata` and `.data` together).

`bloat-check` does not commission. A node that does is 492 bytes bigger on thumbv7em, and
898 bytes on riscv32imac. Most of that, 488 and 722 bytes, is the code that prints the
error with `defmt`: it has to know the codes inside of `CommissionErrorCode`. The methods
of `Commissioner` did not grow on thumbv7em. On riscv32imac, `add_to_fabric` is 428 bytes
bigger, of 13.8 KB.

### Left for later

- `rs-matter-stack` converts these errors into the legacy `Error`: the `stack` step (14).
- The attestation is not verified yet. Then `Attestation` may need to say why it failed.

## `rs-matter-im` and `rs-matter-respond` (step 12)

Before, the IM returned most failures from `handle` as an error. The responder logged it
and dropped the exchange, and the peer waited until it timed out. Now the IM answers each
failure that has an answer, and `handle` returns only the error of the exchange, as
"Where errors are handled" asks.

### Failures of a whole request

"Nothing" means that the peer got no answer. The last column is what the specification
(Interaction Model chapter) asks for. The CHIP SDK does the same, except where noted.

| Failure | Answer before | Answer |
|---|---|---|
| a request, or the `TimedRequest` before it, cannot be decoded | nothing. For the paths of a read or subscribe request, a status by the TLV code, mostly `FAILURE` | `INVALID_ACTION` |
| an event path or a filter of a read request cannot be decoded | nothing, or only the first chunks of the attributes | `INVALID_ACTION`, and no report |
| a later attribute of a write request, or its `MoreChunkedMessages`, cannot be decoded | nothing, or only the `WriteResponse`. The attributes before it were written | `INVALID_ACTION`, and nothing of the message is written. CHIP writes the attributes before a malformed one |
| the `SuppressResponse` of a write or invoke request is not a boolean | the request was processed | `INVALID_ACTION` |
| the opcode is unknown, or does not start an interaction | nothing | `INVALID_ACTION` |
| a read or subscribe request follows a `TimedRequest` | it was processed | `INVALID_ACTION` |
| the next chunk of a write is not a write request, or that of a report not a report | it was decoded as if it were one | `INVALID_ACTION` |
| the peer answers a report with something else than a status | nothing. The report of a subscription was sent again later | `INVALID_ACTION`, and the subscription ends |
| a subscribe request over a session without a fabric, i.e. PASE | nothing | `UNSUPPORTED_ACCESS`, from CHIP |
| a report over a session without a fabric | nothing | `INVALID_SUBSCRIPTION`, from CHIP |
| the response does not fit in a message | nothing | `FAILURE`. CHIP answers a write with `INVALID_ACTION` here, and has a TODO about it |
| an attribute or an event does not fit in a message of its own | empty reports without end | `FAILURE`. CHIP ends the read too |
| the session of the request is gone | nothing | nothing |

A group message never gets an answer. `handle` logs the status with `warn!` when it is
`FAILURE`, as this one tells the peer nothing, and with `debug!` otherwise.

`tests/im/request_failures.rs` has a test for the rows that a peer can cause.

### Failures of a path

- `path_status` in `invoker.rs` picks the status of a TLV error by the operation, as in
  "Which status, for the IM".
- A command whose response does not fit gets the status `FAILURE`, and the other commands
  of the request go on. Before, the whole request got no answer.
- A reply is split into chunks on `TlvNoSpace` only, and only `Status(ConstraintError)`
  ends a list. Before, `TlvCapacityExceeded` ended it too, as both have the same legacy
  code, and so did any other error of an item. Now the attribute gets the status of the
  item that failed.
- A reply has room set aside for its end. The start and the end of its lists now count
  toward it. Before, a read failed when its attributes filled a message to the last byte.

### `InteractionError`

Internal to the crate, in `interaction.rs`. It is the error of the functions that process
one request: `read`, `write`, `invoke`, `subscribe`, and the types that write the
responses.

| Code | `handle` |
|---|---|
| `Status(ImStatusErrorCode)` | sends this status, which ends the interaction |
| `TransportNoSession`, `TransportTxTimeout` and so on, one for each `TransportErrorCode` | returns the `TransportError` |

It takes one byte, and has the shape of `ImClientErrorCode`. Before, eleven places sent
such a status. Now there are two: `handle`, and `recv_status_success`, which answers the
sixth row above. This one is also used for the reports of a subscription, which do not go
through `handle`. What else fails there has no message of the peer to answer: it is
logged, and the report is sent again later, as before.

`TransportError` and `ImStatusErrorCode` convert into it: a `?` with either is right in
each of these functions. Two others do not, as the right answer depends on the place. Each
has a function instead, with a comment that says why:

| Function | For | The interaction ends with |
|---|---|---|
| `undecodable(TlvError)` | decoding a message of the peer | `INVALID_ACTION` |
| `unwritable(TlvError)` | writing a response | `FAILURE` |
| `request_failed(DmError)` | a `DmError` that is not the answer for a path | its status, or `TransportNoSession` for `NoTransaction` |

To need them in few places, a function that only decodes or only writes returns the
`TlvError`, and its caller maps it.

### `EventError`

For `EventEmitter`, `OwnEventEmitter`, the generated `emit` and `emit_for`, and
`InteractionModel::emit_shut_down`. It lives in `rs-matter-dm-core`, next to the traits.

| Code | Raised when |
|---|---|
| `TooLarge` | the event does not fit in the empty ring buffer: a larger `events-ringbuf-size-*` is needed |
| `Data` | the closure could not write the data of the event |

There is no code for the storage. The number of the next event is stored with a
`Persist` that only logs a failure, as the event itself is recorded.

It does not convert into `DmError`. A handler emits an event when its work is done, so an
event that fails must not fail the command. These did so, with a `?`:

- `AclHandler` changes the ACL in memory, emits the events, and then stores it. When an
  event failed, the write was answered with a failure, but the new ACL was active. After a
  restart, the old one was back.
- `AddNOC` was answered with a failure, after the fabric was added.

Both log it now, as CHIP does for the ACL. So do `transport_started` and
`transport_stopped` of the Push AV Stream cluster, which the application calls. They keep
`DmError` for a connection that does not exist. The `UnitTesting` cluster answers with the
number of the event, so it maps the error to `FAILURE`.

### `ExchangeHandler`

`ExchangeHandler::handle` returns `TransportError`, with the contract of
`InteractionModel::handle`: a handler answers its peer itself, and returns only the error
of the exchange. Nobody acts on any other error: the responder logs it and takes the next
exchange.

- The implementations for `SecureChannel` and `Bdx` return the `Transport` code of their
  error. Any other is a handshake or a transfer that failed: they log it with `warn!`.
- A handler of an application that returned e.g. a `BdxError` with `?` no longer compiles,
  and has to do the same.
- `respond_once` logs with `warn!` when the peer stopped answering or the session is gone,
  and with `error!` otherwise. Before, every error was an `error!`.
- The busy responder answers a `TimedRequest` with `BUSY` too, and does not answer a group
  message.

`Responder::run` and `DefaultResponder::run` never end. They return `RunError`, like
`InteractionModel::run`, so that an application can join the two without a conversion.
`NetworkError` converts into `RunError`, for `Matter::run` next to them. `RunError` only
says that a task ended, and the one who gets it cannot do more with the network error.

### What the other functions return

| Error | Functions |
|---|---|
| `TransportError` | `InteractionModel::handle`, `BusyInteractionModel::handle`, `Responder::respond_once` |
| `RunError` | `InteractionModel::run` |
| `DmError` | `InteractionModel::startup` and `factory_reset`, which call the `lifecycle` of the handlers; the calls of a handler in `invoker.rs` |
| `PersistError` | loading, storing and resetting the events and the subscriptions |
| `TlvError` | `expand_read`, `expand_write`, `expand_invoke`, and the filters of the events |

### The fail-safe of a removed fabric

Found while looking at what `InteractionModel::run` can fail with. When a fabric armed the
fail-safe over CASE, and was removed before the fail-safe expired, `FailSafe::expire`
failed with `NotFound`, and the fail-safe stayed armed. `InteractionModel::run` returned
the error, which ended the node.

A fabric that is gone is what the rollback wants, so this is not an error. It was the only
one that `expire` and `check_failsafe_timeout` had, so they no longer return a `Result`.

### Flash

Against step 11 (6f7a734c), `.text`, `.rodata` and `.data` together:

| | thumbv7em | riscv32imac |
|---|---|---|
| `bloat-check` | 1176 bytes smaller | 562 bytes smaller |
| a node that commissions | 1280 bytes smaller | 808 bytes smaller |

The bridge from `DmError` to the legacy `Error` is gone, and so are nine of the places that
sent a status, each an `await` in a future. They make up for most of the new answers.

Decoding a whole write request before its first attribute is written needs the decoder of
`AttrData` in a second place. Reading the fields of a structure makes up for it:
`TLVElement::read` and `read_opt` had the code that finds a field once per type that is read,
and now have it once. The structures of the clusters use these two, and so do the requests of
the IM now.

The future of a responder handler is 32 bytes bigger, as `handle` and `interact` are two
functions now. That is 128 bytes of RAM for the four handlers of `bloat-check`.

### Left for later

- `rs-matter-stack` converts these errors into the legacy `Error`: the `stack` step (14).
- The value of `SuppressResponse` in a write or invoke request is ignored: the peer gets a
  response. CHIP sends none for a write. It is not an error, so not part of this step.

## `rs-matter-dm` (step 13)

Step 8c converted the cluster handlers. This step converts the rest of the crate: what the
handlers call, and what an application calls directly.

### Which traits have an error of their own

An application or a platform implements many traits of this crate. All of them follow the
policy in "Hooks":

| Error | Traits |
|---|---|
| `DmError` | all the others, e.g. `WifiDiag`, `GenDiag`, `TimeZones`, `DiagLogs`, `ModeSelectHooks`, `CameraAvStreamHooks` |
| `NetCtlError` | `NetCtl`, `NetCtlStatus`, `WirelessDiag`, `IpStackCtl` |
| `ModeChangeError` | `ModeHooks` |
| `OtaError` | `OtaImages`, `OtaHttp` |
| `BdxError` | `DiagLogsReceiver`, which is not a hook but the receiving side of a BDX transfer |

Some did not, and were changed:

- `CamAvError`, `CamAvSettingsError`, `ZoneError`, `PushAvError` and `WebRtcError` are gone.
  Each was four or five IM statuses by another name, which the handler only passed on. The
  peer gets the same status for the same failure as before. `DynamicConstraint` was
  `CONSTRAINT_ERROR` in two of them, `CamAvSettingsError` and `PushAvError`, and
  `DYNAMIC_CONSTRAINT_ERROR` in the others.
- `LevelControlHooks::set_device_level`, `FanControlHooks::set_fan` and
  `ColorControlHooks::set_device_color` returned `()` as their error. A fan that refuses a
  setting picks the status now; it was always `INVALID_IN_STATE`. The errors of the other two
  are mostly only logged: a command that changes the level or the colour is answered when the
  transition starts. `ColorLoopSet` and the recall of a scene set the colour before the answer,
  so the peer gets the status of these.
- `ReportDataHandler::handle_report` of `rs-matter-im` returned a bare `ImStatusErrorCode`. It
  answers a report, so it returns `DmError`. `report_failed` in `interaction.rs` makes it the
  status of the answer: `INVALID_ACTION` for a TLV error, as it is the data of the peer that
  cannot be decoded.

### The status codes of a cluster

Besides the IM statuses, a cluster can have status codes of its own, from `0x02` to `0x10`.
The peer gets such a code in the field `ClusterStatus` of the status, together with `FAILURE`.
The meaning of a code depends on the cluster.

Before, a handler stored the code in the context of its request
(`ctx.cmd().set_cluster_status(..)`), and then returned `FAILURE`. A hook has no context, so it
could not fail with such a code. Now the code is a part of the error:

- `DmErrorCode` has 15 more flat codes, `ClusterSpecific02` to `ClusterSpecific10`, named
  after their value. A variant that holds the code would be a second variant with data, and
  take a second byte.
- These names say nothing, so nobody should write them. `codegen` generates the conversion
  from the enum with the status codes of the cluster, and that is what a handler or a hook
  uses: `Err(StatusCode::WindowNotOpen.into())`.
- `codegen` recognizes this enum by its name, `StatusCode` or `StatusCodeEnum`, and by its
  values, which all have to be in the range. Eight clusters have one. The RVC mode clusters
  have a `StatusCode` with other values, which goes into the response of their command.
- `HandlerInvoker` turns the code into `FAILURE` with the cluster status. It logs the path as
  well, as the code says nothing without its cluster.
- `cluster_status` and `set_cluster_status` of `AttrDetails` and `CmdDetails` are gone.

The client gets the code in its error. Before, it got `Status(Failure)`, and had to look for
the code in the response:

- `ImErrorCode` and `ImClientErrorCode` have the same 15 flat codes, and `cluster_status()`
  returns the value of one.
- `codegen` generates the way back to the enum of the cluster, `from_cluster_status`:

  ```rust
  match err.code().cluster_status().and_then(StatusCode::from_cluster_status) {
      Some(StatusCode::WindowNotOpen) => Ok(()), // closed already
      _ => Err(err),
  }
  ```
- `Status::result()` picks the code, for all the places that read the status of a path. The
  conversion from `ImStatusErrorCode` into `ImError` is gone, as it lost the status of the
  cluster.
- A cluster status outside the range is ignored, and the error is the `Status(..)` next to it.
- No conversion leads from these codes to those of `DmErrorCode`. A cluster must not answer
  with a status code of another cluster, so a handler that asks another node picks its own.
- The codes are not a part of `ImStatusErrorCode`, which would save listing them three times.
  That type is also the status on the wire, and there they are not valid.

The tests are in `rs-matter/tests/im/handler_status.rs` and
`rs-matter/tests/data_model/commissioning_window.rs`.

The Push AV Stream Transport handler had none of its 12 codes. Now it checks all that it can
tell from the request and its connections, and the docs of `PushAvStreamHooks` list the codes
for the rest:

| Checked by | Codes |
|---|---|
| the handler | `InvalidTime`, `InvalidCombination`, `InvalidURL`, `InvalidStream` (no stream at all), `DuplicateStreamValues`, `InvalidTransportStatus`, `InvalidTriggerType` |
| the hooks, as it takes the camera, zone and TLS clusters | `InvalidTLSEndpoint`, `InvalidStreamUsage`, `InvalidZone`, `InvalidStream` (not allocated), `InvalidOptions`, `InvalidPreRollLength` |

The checks of the handler run before the hook, so a request with several mistakes can get
another of their codes than in the order of the specification. `ModifyPushTransport` checks its
options in the same way; the specification does not say what to do with invalid ones there. The
tests are in `rs-matter/tests/data_model/push_av_stream.rs`.

### `NetCtlError`

The error of the network controllers: of `NetCtl`, `NetCtlStatus` and `WirelessDiag`. The
Network Commissioning handler calls them, and so does the connection manager (`mgr.rs`).

| Code | `ScanNetworks`, `ConnectNetwork` | All else, e.g. an attribute |
|---|---|---|
| `NetworkNotFound`, `UnsupportedSecurity`, `AuthFailure`, `OtherConnectionFailure`, `IpBindFailed`, `IpV6Failed` | the networking status of that name | `FAILURE` |
| `Other` | the networking status `UnknownError` | `FAILURE` |
| `Busy` | the IM status `BUSY`, as the specification asks when the node cannot scan or connect at the moment | the same |
| `Unsupported` | the IM status `INVALID_ACTION` | the same. `InterfaceEnabled` is refused with it when the interface cannot be disabled |

Before, `NetCtlError` was an enum with a variant `Other(Error)`, for what failed inside of
the controller, e.g. D-Bus. The command then failed with the IM status of the legacy code,
mostly `FAILURE`. `NetCtlStatus` and `WirelessDiag` returned the legacy `Error`.

- It does not convert into `DmError`. `net_ctl_im_failure` in `net_comm.rs` does, and has a
  comment that says why it is a function.
- `NetworksError` converts into it, as `Other`: a controller gets its credentials from the
  store. So do the errors of D-Bus, with the feature `zbus`.
- The callbacks of `scan` and `supported_wifi_bands` cannot fail. They return `ControlFlow`,
  to end early, and that of `last_network_id` returns any value. The handler keeps the error
  of writing its response to itself, so it does not pass through the controller.

The connection manager:

- `run` returns `NetworksError`, and only a failure of the stored networks ends it. The
  handler logs it and returns `RunError`.
- A controller that cannot tell whether it is connected counts as not connected: the manager
  logs it, and tries to connect with its usual pauses. Before, this ended the manager.
- `connect_once` and `connect_with_retries` return `NetCtlError`.

The store of the networks returns `PersistError` from `load_persist` and `reset_persist`.

### `OtaError`

For the OTA images, where they are read from, and the `bdx://` URLs:

| Code | Raised when | Legacy code before |
|---|---|---|
| `InvalidImage` | this is not an OTA image, or its header is not valid | `InvalidData`, `ConstraintError` |
| `BufferTooSmall` | the header does not fit in the buffer | `NoSpace` |
| `Read` | the image cannot be read, or there is none for the file designator | the one of the implementation |
| `InvalidUrl` | `parse_bdx_url` cannot parse the URL | `InvalidData` |

The source of an image logs why it cannot be read, as the provider can only end the transfer.

### What the other functions return

| Error | Functions |
|---|---|
| `ImClientError` | the OTA requestor (`Provider::query`, `apply_update` and `notify_applied`), `TimeSyncClient::refresh_once`, `WebRtcProvHandler::push_outbound` |
| `BdxError` | `DiagLogsReceiver::receive` |
| `ScError` | `send_one_check_in` |
| `RunError` | `TimeSyncClient::run`, which never ends |
| `std::io::Error` | the list of the network interfaces of the operating system |

- The OTA requestor, the time client and the WebRTC provider first open a session, which
  fails with `ScError`. It converts into `ImClientError`, as the request ends with it: a
  `Transport` code stays as it is, and any other is the new code `Session`. Whoever needs to
  know why, e.g. to tell a busy peer from a wrong one, opens the exchange first.
- A `DiagLogsReceiver` that fails with `BdxErrorCode::Aborted(status)` ends the transfer
  with that status.
- `send_one_check_in` returns `Ok(())` for a client that is no longer registered, and
  `push_outbound` for a session that the hooks have nothing to send for. Nobody can act on
  these.

### What changes at run time

- `ScanNetworks` and `ConnectNetwork` are answered with `UnknownError` when the controller
  fails, e.g. because of D-Bus. It was `FAILURE`.
- `ScanNetworks` is answered with `BUSY` while the node is commissioned over Bluetooth and
  cannot do both. It was `FAILURE`.
- `ScanNetworks` fails with `FAILURE` when the scan fails after the first networks are
  already in the response, as the response says `Success` by then.
- The Wi-Fi controllers for wpa_supplicant and NetworkManager no longer report a connection
  when D-Bus fails while they wait for it.
- `wait_changed` of the wpa_supplicant controller looks at the state every few seconds when
  D-Bus fails. Before, it returned at once, each time.
- A time that cannot be stored is still applied, so the time client no longer asks for it
  again, nor emits `TimeFailure`.
- The colour attributes keep the last colour that the device took when `set_device_color`
  fails, and the transition or the colour loop ends, as for the level. Before, they had the
  requested colour. The handler calls the hook first, and then changes the attributes.
- The Push AV commands that allocate, modify, activate or trigger a transport fail with
  `InvalidTime` when the node does not know the time.

### The bridges

`From<Error> for DmError` and `From<Error> for RunError` are gone, and so is
`From<ErrorCode> for ImStatusErrorCode` in `im-core`, which only tests still used. Nothing
converts from the legacy `Error` anymore.

The conversions into it stay until the last step that needs them: one for each error of a
crate, for `rs-matter-stack`, the examples and the test programs.

### Flash

Against step 12 (65f0decb), `.text`, `.rodata` and `.data` together:

| | thumbv7em | riscv32imac |
|---|---|---|
| `bloat-check` | 320 bytes smaller | 42 bytes larger |
| a node that commissions | 132 bytes smaller | 138 bytes larger |

The status codes of the clusters in `DmErrorCode` take about 780 bytes of it on riscv32imac, and
nothing on thumbv7em. Those in `ImErrorCode` and `ImClientErrorCode` take 192 bytes on
thumbv7em and 312 on riscv32imac, only in the node that commissions.

The RAM (`.bss`) stays the same.

### Left for later

- `rs-matter-stack` converts these errors into the legacy `Error`: the `stack` step (14).
