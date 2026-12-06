# Addressing issue [#192](https://github.com/project-chip/rs-matter/issues/192) - `ErrorCode` variants

This document describes the intended end goal for this work and the process of
getting there. Getting to the end goal will require a number of incremental PRs,
hence, if the work stops half way, this document shall help any future implementer
to finish this work.

Firstly, the current error systems relies on having one global errors used across
the system, mainly `ErrorCode` and `IMStatusCode` (see image below). While this is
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
   only needed until step 8.
4. Replace internal uses of `Error`/`ErrorCode` with `NewCrateError`, including
   function signatures.
5. Fix dependents that break.
6. Test, PR.
7. Repeat.
8. When every crate is done, delete `Error` and `ErrorCode` from `rs-matter-utils`,
   together with the bridges that `error_type!` generates and the
   `impl From<Code> for ErrorCode` of each crate.

How an error is traced back to where it happened on targets without `backtrace`,
and where it is logged, is described in "Tracing an error back to where it
happened" below. Each crate step writes the conversions between the crates'
errors with `error_from!`, so that they record the place of the conversion.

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
  where (e.g. "Left for step 7b" in the `im-core` record).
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
  the snapshot. Before that, compare the two token by token (one token per line,
  then `diff`): every difference should come from the template change.
- To measure flash, build `bloat-check` with `cargo build --release` before and
  after, and compare `size -A`. Build both from paths of the same length: the
  source paths in panic locations go into `.rodata`.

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
  `ErrorCode` stay in `utils` alongside its new error types until step 8 — everything
  above keeps compiling against them until its own turn comes.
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
that matter. Step 7b is an example: it was first planned as part of step 7.

| # | crate / unit | distinct vars | `ErrorCode` mentions | `pub fn` | `pub(crate) fn` | notes |
|---|---|---|---|---|---|---|
| 1 | `utils` | 13 | 34 | 35 | 0 | no incoming conversion — the only such crate |
| 2 | **`tlv` + `macros`** *(Unit A)* | 5 | 77 | 67 | 1 | **+ the `ToTLV`/`FromTLV` trait signatures** |
| 3 | `crypto` | 4 | 37 | 7 | 0 |  |
| 4 | `pairing` | 4 | 30 | 10 | 0 |  |
| 5 | `cert` | 16 | 98 | 36 | 0 |  |
| 6 | `im-core` | 24 | 59 | 140 | 0 | widest boundary; `Status(IMStatusCode)` becomes available |
| 7 | `dm-core` | 12 | 49 | 30 | 0 | + the `codegen` templates that emit against `dm-core`'s traits; `dm-clusters` recompiles as the check |
| 7b | the struct builders (`codegen`) | | | | | the `ImClient` closures left by `im-core`; mostly mechanical |
| 8 | `node-core` | 21 | 74 | 67 | 0 |  |
| 9 | `transport` | 21 | 167 | 116 | 19 |  |
| 10 | `bdx` | 4 | 8 | 22 | 7 |  |
| 11 | `sc` | 13 | 62 | 42 | 0 |  |
| 12 | `node` | 6 | 9 | 18 | 0 |  |
| 13 | `onboard` | 6 | 16 | 8 | 4 |  |
| 14 | `im` | 7 | 23 | 19 | 7 |  |
| 15 | `respond` | 0 | 0 | 4 | 0 | free — no `ErrorCode` usage |
| 16 | `dm` | 31 | 624 | 58 | 4 | largest single step; only 2 dependents |
| 17 | `stack` | 1 | 2 | 12 | 0 | **`StackError` is built here** — the collator |
| 18 | `rs-matter` | 0 | 0 | 0 | 0 | free — re-exports `StackError` |

`pub fn` and `pub(crate) fn` count functions returning `Result<_, Error>`; those are
the signatures step 4 changes. Comments and `#[cfg(test)]` items are excluded
throughout. Unit rows sum their members and de-duplicate the variant set.

## Special cases

**Zero-work crates — only two.** `respond` (a thin dispatcher) and `rs-matter` (a
121-line facade) have no `ErrorCode` usage. Skip them in steps 2–4.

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
| Struct builders (`struct_out.rs`) | TLV, and the `ImClient` closures of `im-core` | 7b |
| `HandlerAdaptor` and the id lookups (`handler.rs`, `cluster.rs`) | `dm-core`'s `Handler` trait and lookups | 7 |
| Per-cluster handler traits (`handler.rs`) | the cluster handlers in `rs-matter-dm` | 16 (`dm`) |
| Event helpers (`event.rs`) | the event emitter of `dm-core`, implemented in `rs-matter-im` | to decide, with `im` (14) |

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
signature churn is not. It is also the home of `IMStatusCode`, so this is where
`Status(IMStatusCode)` first becomes available as a payload variant.

**`dm` is the largest single step**: 624 mentions, 31 distinct variants, 62
signatures — but only 2 dependents (`rs-matter`, `stack`), so it ripples almost
nowhere. It lands at #16 because it depends on nearly everything.

## Naming and conversion convention

Variant *names* are crate-local and constrain nobody: the only cross-crate
obligations are the `From` impls and, where relevant, the conversion to
`IMStatusCode`. Nothing `dm` calls its variants affects what `cert` or `tlv` call
theirs, and there is no failure mode available to `dm` that is not also available
to `crypto` — it is simply larger.

What *can* drift is **collapse granularity**. A conversion may legitimately map
several source variants onto one target, logging at the boundary. But if
`node-core` collapses `TlvError`'s five variants into one while `transport` keeps
them distinct, the same underlying failure reaches the top with different detail
depending on the route it took. That is not a correctness problem — the boundary
log preserves the detail either way — but it is the kind of inconsistency that gets
re-litigated in every PR unless a rule is agreed first.

The rule is: **collapse at the layer where the distinction stops being
actionable.** If a caller could plausibly branch on the difference, keep it; if no
caller could, collapse it and log.

With `alloc` and `backtrace`, a conversion keeps the error it converts as the
source of the new one (`new_with_details`): the new error captures its own
backtrace, and `Debug` prints its code and backtrace, then those of the source.
The bridge from `Error2` to `Error` does this, and a conversion between two
`Error2` types should do the same. When backtraces are disabled at run time (e.g.
`RUST_BACKTRACE` is not set) and the error has no source of its own, it is not
kept, as it would add only its code at the cost of an allocation. Without these
features, only the code is converted.

A code says what happened, not who caused it. A crate often cannot tell
whether an input came from the peer, from storage or from the node's own code;
the caller can, and it decides how to answer.

A failure that is impossible unless the code is wrong, e.g. on a length fixed by
a type or a constant, gets no code: it is an `unwrap!`. Never panic on data that
comes from storage or that a peer can reach: a wrong guess becomes a boot loop
or a remote reboot.

Each crate defines its error with `error_type!` from `rs-matter-utils`: a newtype
over `Error2` with the crate's code. The orphan rule forbids
`impl From<OtherError> for ItsError` when both are `Error2` types, but allows it
for the newtype. So a crate implements `From` for the errors of the crates below
it with `error_from!`, and `?` converts them. The `From` uses `Error2::convert`,
which, with `alloc` and `backtrace`, keeps the converted error as the source:

```rust
rs_matter_utils::error_type!(
    /// The error of `rs-matter-cert`.
    pub CertError, CertErrorCode
);

// Converts the code with `From<TlvErrorCode> for CertErrorCode`
rs_matter_utils::error_from!(TlvError => CertError);
```

A body after the types replaces the conversion of the code, e.g.
`error_from!(TlvError => ImError, |err| err.convert(ImErrorCode::InvalidResponse).into())`.
`error_type!` also generates the bridges from the code and from the newtype to
the legacy `Error`, so the code only needs `impl From<ItsCode> for ErrorCode`.

The newtype dereferences to the `Error2`, e.g. for its `details` and `backtrace`.

## Code values

Most error codes can have any values. Values only need care when an error is
converted into another one in many places, so that the conversion has a large
effect on flash. Today that is the conversion from `TlvError` into `DmError`:
`DmErrorCode` holds the TLV codes and the IM status codes, and handlers convert
a `TlvError` into a `DmError` with `?` in hundreds of places. Other codes do not
need this, even when they hold the codes of another error: `ImErrorCode` holds
the IM status codes, but it is not converted often, so its values are left to
the compiler. This section lists the values that need care, so that we can see
in one place that they do not clash. This is the target; the values are not all
in place yet.

This matters because a conversion costs nothing only when each code has the
same byte value on both sides. Then the `?` does nothing at run time and adds no
code. If the values differ, every `?` gets a few extra instructions. So for
`DmErrorCode`, the TLV codes need values that:

1. are not used by any IM status code, as both kinds share `DmErrorCode`, and
2. are the same in `TlvErrorCode` and in `DmErrorCode`.

`DmErrorCode` cannot write these values down itself: it holds a whole
`IMStatusCode` in its `Status` variant, and an enum like that stays one byte only
if the compiler picks the values of its other variants. Instead it gets the
right values from the order of its variants. See "How `DmErrorCode` gets the same
values" below.

A new error on a hot path like this one follows the same approach, and adds its
values here.

### The value ranges

| Range | Used by |
|---|---|
| `0x00`, `0x01` | `IMStatusCode::Success`, `IMStatusCode::Failure` |
| `0x02`-`0x0F` | `TlvErrorCode` (7 used, the rest free for new TLV codes) |
| `0x10`-`0x7C` | Nothing |
| `0x7D`-`0xD1` | `IMStatusCode` |
| `0xD2`-`0xFF` | Nothing. Kept free because the spec adds new status codes here |

### `TlvErrorCode`

| Code | Value | Value today |
|---|---|---|
| `Malformed` | `0x02` | `0x00` |
| `TypeMismatch` | `0x03` | `0x01` |
| `NotFound` | `0x04` | `0x02` |
| `InvalidValue` | `0x05` | `0x03` |
| `CapacityExceeded` | `0x06` | `0x04` |
| `UnexpectedNull` | `0x07` | `0x05` |
| `NoSpace` | `0x08` | `0x06` |

Today the TLV codes start at `0x00`, so `Malformed` and `TypeMismatch` have the
same values as `Success` and `Failure`. They start there because each TLV code
has the value of the legacy `ErrorCode` it maps to, which keeps the bridge to the
legacy `Error` free. To move them, give the first legacy code an explicit value,
`InvalidData = 2`: the legacy codes and the TLV codes then both start at `0x02`,
and the bridge stays free.

`TlvErrorCode` must also list its codes in the order of their values. Today it
lists `NoSpace` before `UnexpectedNull`, so those two swap places in the
declaration. The next section explains why the order matters.

### `IMStatusCode`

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

`DmErrorCode` looks like this (the full version is in the `dm-core` section of
Appendix B):

```rust
pub enum DmErrorCode {
    TlvMalformed,
    TlvTypeMismatch,
    // ... the other TLV codes
    Status(IMStatusCode),
}
```

We cannot write `TlvMalformed = 0x02` here. Rust allows an explicit value only
when the enum has `#[repr(u8)]`, and with `#[repr(u8)]` the `Status` variant
needs a second byte: one byte to say which variant it is, and one for the
`IMStatusCode`. Without `#[repr(u8)]`, the whole enum fits in one byte, but the
compiler chooses the values of `TlvMalformed`, `TlvTypeMismatch` and the rest.

The compiler always chooses values that no `IMStatusCode` uses, so these
variants never clash with a status. Today's compiler gives them `0x02`, `0x03`,
`0x04` and on, in the order they are written in the enum.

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

A `From` conversion is needed only where an error is passed up into a crate with a
different error type. The aim is to need few of them:

- An error is handled by the first caller that can turn it into something for the
  peer. Until then it is passed up unchanged.
- An error that corresponds to an IM status is handled inside `rs-matter-im` and
  written into the reply. A request that cannot be parsed is answered with a Status
  Response carrying `INVALID_ACTION`, and the interaction ends. Data that cannot be
  decoded inside an otherwise valid request is answered per path:
  `INVALID_COMMAND` for a command field, `CONSTRAINT_ERROR` for an attribute value
  outside its constraints.
- `InteractionModel::handle` returns only the errors of the `Exchange` itself: a
  send or receive that failed, a timeout, a session that is gone.

The Matter spec asks for this, and the CHIP SDK works this way: its
`InteractionModelEngine::OnMessageReceived` turns the status of each request
handler into a Status Response, and returns only the error of sending it. In
rs-matter today, a TLV error while parsing a request (e.g. in `req.inv_requests()?`)
is still returned from `handle` as an error, and the exchange is dropped without a
reply.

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
  status is `FAILURE` or the error is `NoMemory`, i.e. when the node could not
  answer with a more specific status. Statuses from the path expansion, e.g. an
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
are to be revisited when their crates are converted. `respond_once` logs every
error that abandons an exchange with `error!`; once the IM answers its own errors
with a status, mostly exchange errors reach it, and it can log them by cause.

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
proposal was `{ NoSpace, Tlv, Status(IMStatusCode) }`, with every other TLV code
collapsed into `Tlv`. It is not the target: a collapse is a compare at every `?`
between the TLV calls and the handlers, and these are many. The target keeps
every TLV code at the value it has in `TlvErrorCode`, so the conversion compiles
to nothing. See "`DmError`" in the `dm-core` section of Appendix B.

### Handlers that end on a builder call

The builders that `codegen` generates for the cluster structs
(`codegen/src/idl/struct_out.rs`) only do TLV work, but still return the legacy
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
- Have the builders return `DmError`, which holds every TLV code (see "`DmError`"
  in Appendix B). But the builders also build the requests of `ImClient`, whose
  closures should return `TlvError` (see "Left for step 7b" in the `im-core`
  record). A handler error has no meaning in a request.

So the wraps are the way, with their cost measured on thumbv7em for a realistic
set of clusters.

This is step 7b, after `dm-core`, not part of it. The builders are not part of
`dm-core`, and nothing in the `dm-core` step depends on them. Each wrap is in its
final form whenever it is made: when the handlers in `rs-matter-dm` move to
`DmError` (step 16), a tail that ends on a builder needs a wrap either way,
`TlvError` into `DmError` if the builders have changed, or the legacy `Error`
into `DmError` if they have not. Once the struct builders return `TlvError`, the
build closures of `ImClient` can return `TlvError` too, which finishes what the
`im-core` step left (see "Left for step 7b" in its record).

---

# Appendix A - ErrorCode / IMStatusCode usage by crate (production code only)

These counts are from before the `tlv` step and are not updated as the crates are
converted.

Generated from source. Counts qualified-path mentions (`ErrorCode::X`, `IMStatusCode::X`) in each crate's `src/`, with **line comments and every `#[cfg(test)]` item removed**, and the `tests/` and `examples/` workspace members excluded. Blank cells are zero.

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

## IMStatusCode (35 variants)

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

Two things in this crate deliberately still name the legacy `Error`, because
converting them breaks a dependent that has not had its turn yet:

- `WriteBuf::append_with_buf` takes a caller-supplied callback that fills a byte
  slice. That callback can fail for reasons utils knows nothing about, so the right signature is a free generic `E` with no bound, since the method only propagates the callback's error and never produces one of its own. Pinning it to `BufferError`
  would force `sc` and `dm` to funnel foreign errors through a utils variant.
- The `write_split!` macro raises `BufferErrorCode::BufferTooSmall`, but widens the
  result to the legacy `Error` via the bridge so that its callers, all in
  `transport`'s mDNS code, keep compiling. Once `transport` is converted the macro
  returns `BufferError` and those callers convert it explicitly.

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
| `Status(IMStatusCode)` | The peer answered with this status. Never `Success`, which is not an error. | `to_error_code()` of the status, or `Failure` |
| `InvalidResponse` | The response cannot be decoded, or lacks what was asked for. | `InvalidData` |

`InvalidResponse` fits in a value that `IMStatusCode` leaves unused, so the code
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
`transport` sets it to the legacy `Error` for now, and to its own error on its
step. The chunk traits (`ImReadChunk`, `ImInvokeChunk`, `ImWriteHandle`) have the
same associated `Error`, which `ImClient` ties to its own. Their `response()`
returns it too, not `ImError`: the implementations first get the received message
from the exchange, which can fail for reasons of the exchange.

The helpers `read_attr`, `read_attr_with`, `write_attr`, `invoke_cmd` and
`complete_invoke`, and the `<Cluster>ClientView` that `codegen` generates, return
the client's error. They create errors of their own, a malformed response or the
peer's status, as an `ImError`, hence the bound. It is `From<ImError>` only, not
also `From<TlvError>`: this generic code meets a TLV error only when it decodes a
response, which is an `InvalidResponse`, and without the bound a `?` cannot pass
such an error on as a `TlvError` by mistake. A TLV error raised while building a
request is the implementor's to handle, and the implementor knows its own error
type.

For the `transport` step: `From<ImError> for TransportError` must keep
`Status(IMStatusCode)`. Generic code only passes the error along, and the
application, which knows the concrete type, is the one that branches on e.g.
`UnsupportedAttribute`.

### The bridge

`src/error.rs` holds everything that names the legacy `Error` or `ErrorCode`:
`From<ErrorCode> for IMStatusCode`, `From<Error> for IMStatusCode` (how `im` and
`dm` turn a handler's error into a status), `IMStatusCode::to_error_code()`
(still used by `transport` and `dm`), and `From<ImErrorCode> for ErrorCode`, from
which `error_type!` makes `From<ImError> for Error`. They have to live here, as
`rs-matter-utils` cannot see `IMStatusCode`.

The module is private: `rs-matter-im` glob-re-exports this crate, and a public
`error` module would clash with its own `error` import. `ImError` and
`ImErrorCode` are re-exported at the root.

### Left for step 7b

This was first left for the `dm-core` step. It does not depend on `dm-core`, so
it became a step of its own, 7b, after `dm-core`.

The build closures of `ImClient` (and of `Exchange::group_invoke_with` in
`transport`) still return the legacy `Error`, the one use of it in `im-core`
outside of the bridge. They should return `TlvError`, as they only build the
request. But the closure of a command with fields fills them with the builders
that `codegen` generates for the cluster structs, which still return `Error`, and
converting those touches the tail of most cluster handlers (see "Handlers that
end on a builder call"). Once they return `TlvError`:

1. Switch the 17 closure bounds in `im-core/src/client.rs` and
   `transport/src/proto/im.rs`, and the bound of the `request` closure of the
   generated command clients (`codegen/src/idl/client.rs`).
2. Remove the `Ok(..?)` wraps around closures that end on a builder call: search
   for `TODO: Ok(..?)`. There are four in the `codegen` templates, and others
   in `dm/src/clusters/time_sync/client.rs`, `rs-matter/tests/binding.rs`,
   `tests/src/bin/light_tests.rs` and `examples/src/bin/onoff_light_switch.rs`.
3. Make the re-export of `Error` in `im-core/src/error.rs` private, like
   `ErrorCode`.

## `rs-matter-dm-core` (in progress)

### What the handlers return

A cluster handler implements `Handler` (`dm-core/src/handler.rs`), whose methods
fail in two different ways.

`read`, `write` and `invoke` fail a path of a request. The IM turns each of their
errors into a status in the reply, except `NoSpace`, on which it chunks
(`im/src/invoker.rs`). They return `DmError`, below.

Errors from other crates also reach these handlers: errors from storage
(`KvBlobStore`), the fabrics, the fail-safe, PASE, crypto, cert and the network
controller. These errors also end up as a status in the reply. There are two
ways to choose that status:

- A `From` impl converts the other crate's error into a `DmError` with a
  suitable status, and logs the other crate's error, so that its details are not
  lost. This is possible only for some crates; see "Where this ends up" below.
- Where the spec asks for a particular status, the handler chooses it itself.

A handler that needs to act on one of these errors does so before converting
it, while it still has the other crate's error. For example, `noc.rs` turns a
label conflict error from the fabrics into the `NocLabelConflict` status.

These conversions happen in only a few places and not on the hot path, so unlike
the conversion from `TlvError`, it is fine if they cost a few bytes.

### Where this ends up

A read of an attribute goes through three pieces of code, in three crates. For
the `OnTime` attribute of the On/Off cluster:

1. The IM calls `Handler::read`, a trait of `dm-core`
   (`rs-matter-dm-core/src/handler.rs`).
2. `codegen` generates, for each cluster, an implementation of `Handler`: the
   `read` of `HandlerAdaptor<T>` in `rs-matter-dm-clusters` (for On/Off, in
   `clusters_generated/on_off.rs` under the build's `OUT_DIR`). It finds the
   attribute and calls the method for it, `on_time`, of a trait that `codegen`
   also generates for each cluster, `ClusterHandler`.
3. `rs-matter-dm` implements `ClusterHandler` for each cluster: here
   `OnOffHandler::on_time`, in `rs-matter-dm/src/clusters/app/on_off.rs`.

The error goes back the other way: `on_time` returns it, and `read` passes it on
with `?`. At the end of the `dm-core` step it looks like this:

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

The order of the steps cannot avoid the bridge here. It makes sure that when a
crate is converted, the crates it calls into are converted already. But
`dm-core` does not call into `rs-matter-dm`: it defines `Handler`, and
`rs-matter-dm` fills it in, as `rs-matter-dm` depends on `dm-core` and not the
other way round. So the errors that `rs-matter-dm` creates pass through the
signature of `dm-core`'s trait while `rs-matter-dm` still uses the legacy
`Error`.

In the `dm` step, `ClusterHandler` (the trait that `codegen` generates for each
cluster) returns `DmError` too, and so do the handlers in `rs-matter-dm`. Then
`attr_read_result?` converts nothing, and the bridge `From<Error> for DmError`
goes.

**`DmError` holds TLV codes and statuses only. That is enough as long as every
error of a handler ends as one of two things:** a reply split into chunks
(`TlvNoSpace`), or a status sent to the peer. Today that is true:
`rs-matter-im/src/invoker.rs` chunks on `NoSpace` and turns every other error of
a handler into a status. No error of a handler ends the interaction or goes
anywhere else. The CHIP SDK works the same way: an attribute or a command
handler ends with a status, and an error that is not a status becomes
`FAILURE`. If a handler ever needs to report something else, it becomes a code
of `DmError`'s own, after `Status` (see "Code values").

So in the `dm` step, every error that a handler in `rs-matter-dm` gets from
another crate is turned into a `DmError` with a chosen status, at the `?` where
the handler gets it. Rust allows `impl From<X> for DmError` only in `dm-core`
or in the crate that defines `X`, so where that `From` can live depends on the
crate:

| Error of | Depends on `dm-core`? | Where `From<..> for DmError` lives |
|---|---|---|
| `node-core`, `sc`, `transport`, `im`, `node` | yes | in that crate, written at its step |
| `crypto` | no, but `dm-core` depends on `crypto` | in `dm-core` |
| `cert`, `bdx` | no, and `dm-core` does not depend on them | nowhere: the handler converts with `.map_err(..)` |

For `cert` that fits anyway: a device answers a bad certificate with a status
that depends on the command (`INVALID_COMMAND` for AddTrustedRootCertificate,
the `InvalidNOC` NOCResponse for AddNOC; see the `cert` record), so the handler
picks it.

### `DmError`

```rust
pub enum DmErrorCode {
    // The TLV codes. They must come first, and in the same order as in
    // `TlvErrorCode`. The compiler then gives each one the same value as in
    // `TlvErrorCode`, so converting a `TlvError` into a `DmError` costs
    // nothing. See "Code values" in docs/error-refactor-issue-192.md.
    TlvMalformed,
    TlvTypeMismatch,
    TlvNotFound,
    TlvInvalidValue,
    TlvCapacityExceeded,
    TlvUnexpectedNull,
    /// The TLV writer ran out of room. The IM splits the reply into chunks;
    /// this is not reported to the peer.
    TlvNoSpace,
    /// A failure to report to the peer as this status. Never `Success`.
    Status(IMStatusCode),
    // Codes of `DmError`'s own, if it ever needs any, go here
}
```

`TlvErrorCode` gets a matching comment: its order is copied by `DmErrorCode`, so
a new code goes at the end of both.

A test checks that `DmErrorCode` is one byte and that each `Tlv` variant has the
same byte as its `TlvErrorCode`. "Code values" explains why both hold.

#### Why keep every TLV code

We could collapse all TLV codes except `NoSpace` into one `Tlv` code, as an
earlier proposal did. But then the conversion has to check each code, at every
`?` where a handler passes on a TLV error. Two tests measured what that costs.

The first test used the real code in `bloat-check`. Today, the bridge from
`TlvErrorCode` to the legacy `ErrorCode` costs nothing, because each TLV code has
the same value on both sides. For the test, the bridge was changed to collapse
the TLV codes, and `bloat-check` was built again, with `opt-level = "z"`:

| Change to the bridge | x86_64 | thumbv7em (nRF52) |
|---|---|---|
| None (today) | 756,967 bytes | 286,948 bytes |
| Two groups: `NoSpace`, and the rest | +2,544 (+0.3%) | +2,060 (+0.7%) |
| Three groups: `NoSpace`, `InvalidValue` with `CapacityExceeded`, and the rest | +11,696 (+1.5%) | +8,848 (+3.1%) |

These numbers are the `.text` size. The test changes every conversion from a
TLV error into the legacy `Error`, not only the conversions in handlers, so the
cost for `DmError` alone would be lower.

The second test used small generated code: 200 functions shaped like a command
handler (three reads, two writes and an end), so 1,200 `?`. Each function
returns a different shape of `DmErrorCode`:

| Shape of `DmErrorCode` | Extra bytes per `?`, x86_64 | Extra bytes per `?`, thumbv7em |
|---|---|---|
| None: the handler returns `TlvError` | 0 | 0 |
| `{ NoSpace, Tlv, Status(IMStatusCode) }` | 6.2 | 7.7 |
| `{ Tlv(TlvErrorCode), Status(IMStatusCode) }` (two bytes) | 2.8 | 3.0 |
| The shape above | 0 | 0 |

Only one result of this test is reliable: the shape above costs exactly the same
as no conversion, on both targets. The other numbers depend on how the compiler
lays out the code, not only on the conversion:

- On thumbv7em, the compiler moves repeated instruction sequences into shared
  functions (the "machine outliner"). The 200 generated functions are almost the
  same, so this saves far more than it would in real code, and a small change in
  the code changes the result by kilobytes. The thumbv7em column above is
  therefore measured with the outliner turned off
  (`-C llvm-args=-enable-machine-outliner=never`). With it on, the collapsed
  shape costs 3.1 bytes per `?` and the two-byte shape is slightly smaller than
  no conversion.
- Adding a `debug!` to the `From` stops the compiler from inlining it. The
  compiler then sends all six `?` of a function to one shared call of the `From`,
  which made the result smaller than no conversion at all.

So the first test, on the real code, is the one to use for the cost.

Keeping every code also means the IM can log the exact TLV code when it turns
the error into a status (see "Where to log"). The `From` does not need to log.

It also fixes a bug. Today `TlvErrorCode::CapacityExceeded` has the same value
as the legacy `ConstraintError`, which a handler returns to say "end of the
list". So a TLV error while reading a list item ends the list early. In
`DmErrorCode`, `TlvCapacityExceeded` and `Status(ConstraintError)` are different
values.

### Which status

This is the target for the IM. It is made in the `im` step (14), not in this
one (see "Left for later").

The IM picks the status of a TLV error by where it happened, as "Where errors
are handled" asks:

| Path | TLV code | Status |
|---|---|---|
| `write` | any but `TlvNoSpace` | `CONSTRAINT_ERROR` |
| `invoke` | any but `TlvNoSpace` | `INVALID_COMMAND` |
| `read` | any but `TlvNoSpace` | `FAILURE` |

- `write`: `TestCluster.yaml` expects `CONSTRAINT_ERROR` for each value it
  writes that is invalid: an integer out of range, the null value of a nullable
  type, an enum or bitmap value that is not defined, a string that is too long.
- `invoke`: the dispatcher that CHIP generates (`IMClusterCommandHandler.cpp`)
  answers any failure to decode a command with `InvalidCommand`.
- `read`: a read decodes only stored data, and the TLV writer raises only
  `NoSpace`.

Today a TLV error becomes a status by its code instead: `CapacityExceeded` and
`UnexpectedNull` give `CONSTRAINT_ERROR`, `NotFound` gives `NOT_FOUND`, the rest
`FAILURE`. What changes:

- A command field that is missing gives `INVALID_COMMAND` rather than
  `NOT_FOUND`, as in CHIP.
- An enum value that is not defined, in a command field, gives
  `INVALID_COMMAND` rather than `FAILURE`. CHIP decodes such a value as
  `kUnknownEnumValue` and leaves it to the handler: 21 of its handlers answer
  `InvalidCommand`, 24 `ConstraintError`. A handler here that wants
  `CONSTRAINT_ERROR` converts the `TlvError` of the field itself. One step of
  `TestCluster.yaml`, "Send a command with a vendor_id and invalid enum",
  expects `FAILURE`, which in CHIP comes from encoding the response with
  `kUnknownEnumValue` in it. `handle_test_enums_request` in `unit_testing.rs`
  has to give it.

As the TLV codes reach the IM, the table can later be refined in one place, e.g.
`TlvInvalidValue` on `invoke` to `CONSTRAINT_ERROR`, at no cost at the `?`.

### Bridges

- The legacy `ErrorCode` starts at `InvalidData = 2`, so that the TLV codes move
  to their values in "Code values" and the bridge from `TlvErrorCode` stays
  free.
- `From<Error> for DmError`, for the handlers in `rs-matter-dm` until its step:
  the legacy `NoSpace` gives `TlvNoSpace`, the rest a status through
  `From<ErrorCode> for IMStatusCode`. The legacy `ConstraintError` is still also
  `CapacityExceeded`, so the end-of-list bug stays in those handlers until then.
  This is the kind of shim "Why this order" avoids, but it cannot be avoided
  here: the handler trait is defined below the crates that implement it.

### What this step changes, and what it leaves

This step changes the traits and types that `dm-core` owns, and the `codegen`
templates that emit code against them. Other crates change only as far as they
must to compile. It does not change the cluster handlers in `rs-matter-dm`
(step 16), nor the struct builders (step 7b):

- The `Handler` trait in `dm-core` returns `DmError` from `read`, `write` and
  `invoke`.
- The traits that `codegen` generates for each cluster (e.g. `ClusterHandler`
  for On/Off), which the handlers in `rs-matter-dm` implement, keep returning
  the legacy `Error`. The generated `HandlerAdaptor`, which turns such a handler
  into a `Handler`, converts the legacy `Error` into a `DmError` with the bridge
  above. Changing the generated traits now would mean changing every cluster
  handler in `rs-matter-dm` (624 mentions of `ErrorCode`) in this step.
- The IM converts the `DmError` of a handler back into the legacy `Error`, so
  that nothing else in the IM changes. The IM starts to act on `DmError` in the
  `im` step (14).

### Left for later

- The struct builders that `codegen` generates return the legacy `Error`, and
  so do the build closures of `ImClient`. Step 7b, right after this one.
- The IM acts on `DmError` in the `im` step (14). It splits a reply into chunks
  on `TlvNoSpace`, takes only `Status(ConstraintError)` as the end of a list
  (which fixes the bug described in "`DmError`"), and picks the status of a TLV
  error by where it happened, as in "Which status". After the change to the
  statuses, run the `TestCluster` YAML tests (with `cargo xtask itest`).
- `EventEmitter::emit_event` (`handler.rs`) and the generated `emit_for` and
  `emit` (`codegen/src/idl/event.rs`) still use the legacy `Error`. Their only
  failures are TLV failures, as `EventWriter` in `rs-matter-im` handles an event
  that is too large out of band, so they should use `TlvError`. But the emitter
  is implemented in `rs-matter-im` (`context.rs`, `report.rs`) and called in 14
  files with about 35 calls, so it goes with the `im` step (14).
- `Handler::run`, `Handler::lifecycle` and `HandlerContext::broadcast_lifecycle`
  still return the legacy `Error`. Their errors come out only at the stack, so
  their type is decided at the `stack` step, where `StackError` is built: a type
  of their own, or an error type associated with `Handler`. An associated type
  is harder than it looks, because a chain of handlers combines handlers that
  would each have their own error type.
- `KvBlobStore` and `Persist` (`persist.rs`) still use the legacy `Error`. Their
  errors come from storage, not from a request, so they are not `DmError`.
  `KvBlobStore` is implemented outside `dm-core` (in `rs-matter-node`,
  `rs-matter-im`, `rs-matter-dm` and the tests), so it needs an error type that
  those implementations can fill in, like the associated `Error` of `ImClient`.
  This is a design of its own and is left for a separate step.
- `GroupMembership::is_member` (`groups.rs`) still returns the legacy `Error`.
  It is implemented by `rs-matter-node`, from its group table, so its error
  comes from there. Decide its type at the `node` step.
- The generated per-cluster traits move to `DmError` in the `dm` step. The
  bridge `From<Error> for DmError` goes then. At that point,
  `handle_test_enums_request` in `unit_testing.rs` has to return `FAILURE`
  for an enum value that is not defined, which `TestCluster.yaml` expects (see
  "Which status"). Until then it gets `FAILURE` through the bridge, as today.

### Plan

Each commit builds and passes the checks in "Working on a step" on its own.
"No change in behaviour" means that every status sent to a peer stays the same.

Before each of commits 3 to 5, make the change in `dm-core` and count what breaks
in other crates, per crate and file. If more than a few places break outside
`dm-core` and the `codegen` templates, stop and decide before fixing them: the
fix may belong in a step of its own.

The first version of this plan had seven more commits. The struct builders and
the `ImClient` closures (old commits 3 to 6) moved to step 7b. The IM acting on
`DmError` and the event emitter (old commits 10 to 12) moved to the `im` step.

**Part 1: groundwork**

1. **Move the TLV codes to `0x02`-`0x08`.** In `rs-matter-utils`, give the first
   legacy code an explicit value, `InvalidData = 2`. In `rs-matter-tlv`, declare
   `UnexpectedNull` before `NoSpace`, so that the order of the declaration is the
   order of the values. Add a test in `rs-matter-tlv` that checks the value of
   each code against the table in "Code values".

   This moves every legacy code up by 2, not only the ones that TLV codes map
   to, because the legacy codes have no explicit values: each one is the value
   of the previous one plus 1. Nothing depends on the numbers. The only code
   that uses them is the codes of `tlv`, `crypto`, `cert` and `pairing`, which
   are defined as `ErrorCode::X as u8`, so they move too and their bridges stay
   free. No legacy code is cast to a number, stored or sent to a peer, and the
   enum stays one byte (85 codes, so the last is 86). No change in behaviour.

   **Done.** One thing differed from the plan: the flash size changed, by a
   little. `bloat-check` got 300 bytes smaller on thumbv7em and 512 bytes
   bigger on x86_64 (`.text`; `.rodata` is the same). The cause is how Rust
   stores `Ok` in a `Result<_, Error>`: it uses a byte value that no error code
   has. Before, that was 255, the value after the last code. Now the codes
   start at 2, and Rust uses 1. The same happens for `Result<_, TlvError>`. So
   every function that builds or checks such a `Result` compares with a
   different number, and the compiler picks slightly different instructions:
   110 functions changed on x86_64 and about 600 on thumbv7em, most by a few
   bytes, in both directions.

   The comparison is with a build from the same day: the x86_64 baseline had
   moved from the one measured earlier (756,967 to 757,351 bytes) without any
   change in the code, so earlier and later numbers should not be compared.
2. **Add `DmError` to `dm-core`, unused.** A new `src/error.rs` with
   `DmErrorCode` as in "`DmError`" above, `From<TlvError> for DmError`, the two
   bridges to and from the legacy `Error`, and the tests: the code is one byte,
   and each `Tlv` variant has the same byte as its `TlvErrorCode`. Nothing uses
   it yet, so this commit only shows the type and its tests.

   **Done.** What differed from the plan:
   - The module is `src/dm_error.rs`, not `src/error.rs`. The name `error` is
     taken at the root of `dm-core` by the re-export of the legacy
     `rs_matter_utils::error`, which the macros that `dm-core` exports use. A
     TODO says to rename the module when the legacy `Error` is gone.
     `DmError` and `DmErrorCode` are re-exported at the root.
   - `rs-matter-utils` got a small addition: `Error::convert`, on the legacy
     `Error`. The bridge from the legacy `Error` into `DmError` uses it to keep
     the legacy error as the source with `alloc` and `backtrace`, as
     `Error2::convert` does for the other conversions. It goes with the legacy
     `Error`.
   - `bloat-check` is exactly the same size as after commit 1, on both targets.

**Part 2: the helpers in `dm-core`**

These change the helpers that the generated `HandlerAdaptor` calls, before the
`Handler` trait itself, so that commit 5 stays small.

3. **The reply traits return `TlvError`.** `Reply`, `ReadReply` and
   `InvokeReply` (`reply.rs`) only write TLV, so they return `TlvError`. Callers
   that return the legacy `Error` still compile through the bridge, except where
   a reply call is the last call of a function, which needs `Ok(..?)`. Without
   this commit, every reply in the generated `HandlerAdaptor` would go through
   the bridge from the legacy `Error` into `DmError` in commit 5, which is not
   free.

   **Done.** What broke, and how it was fixed:
   - In `dm-core`: `Cluster::read` (`cluster.rs`), whose six arms end on a
     reply call. The `match` is now a statement with `?` on each reply call,
     followed by `Ok(())`. Not `Ok(match ..)`: the arms give `()`, and clippy
     rejects passing `()` to a function (`unit_arg`).
   - In `codegen`: three lines of the `HandlerAdaptor` template, where an arm
     of an attribute read ends on `Reply::set` or `Reply::complete`. They are
     wrapped in `Ok(..?)`. The value is `()`, so the wrap copies nothing. This
     is 2,542 places in the generated code, and 89 in the snapshot of the
     `UnitTesting` cluster, which was regenerated and compared token by token.
   - In the tests: the hand-written handler in
     `rs-matter/tests/common/e2e/im/echo_cluster.rs`, fixed like
     `Cluster::read`.
   - Nothing else: `rs-matter-dm`, the examples and the `tests` crate did not
     need a change.

   `bloat-check` got smaller: 292 bytes of `.text` on thumbv7em and 384 on
   x86_64, compared with a build of the commit before, made the same day. Why
   was not looked into.
4. **Lookups and checks return `DmError`.** `AttrDetails::check_dataver` and
   `AttrDetails::cluster` (`attribute.rs`), the reads of the global attributes in
   `cluster.rs`, and the `TryFrom` impls that turn an id into an attribute,
   command or event id (`attribute.rs`, `command.rs`, `event.rs` and their
   copies in `codegen/src/idl/cluster.rs`). They fail only with a status (e.g.
   `UnsupportedAttribute`, `DataVersionMismatch`) or a TLV error. Update the
   snapshot.

   **Done.** Each failure became the status that its legacy code was reported
   as: e.g. `AttributeNotFound` became `Status(UnsupportedAttribute)` and
   `ClusterNotFound` became `Status(UnsupportedCluster)`. No status sent to a
   peer changed. What else was needed:
   - `dm-core` re-exports `IMStatusCode` at its root, next to `DmError`. The
     macros that `dm-core` exports (`attribute_enum!`, `command_enum!`,
     `event_enum!`) are expanded in other crates, so they need a public path to
     it. Code that creates a `DmErrorCode::Status` needs it too.
   - What broke outside `dm-core` was two places: the template of the
     `HandlerAdaptor`, and the hand-written handler in
     `rs-matter/tests/common/e2e/im/echo_cluster.rs`. In both, the read of a
     system attribute now returns `DmError`, while the function still returns
     the legacy `Error`. Both are wrapped in `Ok(..?)` with a TODO, and commit 5
     removes the wraps. The snapshot of the `UnitTesting` cluster was
     regenerated and compared token by token.
   - Before `ArrayAttributeRead::new` and `ArrayAttributeWrite::new` were added
     (see below), `bloat-check` got bigger: 932 bytes of `.text` on thumbv7em, and 272 bytes
     of `.text` and 184 of `.rodata` on x86_64. This is the bridge from
     `DmError` back into the legacy `Error`, `From<DmError> for Error`, a new
     function of 190 bytes on thumbv7em. The generated `HandlerAdaptor` calls it
     where its `?` meets the lookups (`AttributeId::try_from(..)?`,
     `check_dataver(..)?`), because it still returns the legacy `Error`. The
     calls also changed what the compiler inlines, which moved several
     kilobytes between the handler functions. In commit 5 the adaptor returns
     `DmError`, so these `?` should no longer convert anything. The IM still
     calls the bridge in commit 5, in its three calls of the handler.
   - `ArrayAttributeRead::new` and `ArrayAttributeWrite::new` (`attribute.rs`)
     were missing from this plan, and were added to this commit. The first
     fails only with TLV errors, so it returns `TlvError`. The second also
     fails with `InvalidAction` for an index it does not support, so it returns
     `DmError`. Their callers (the generated `HandlerAdaptor` and
     `echo_cluster.rs`) needed no change. A check of every use of the legacy
     `Error` left in `dm-core` found nothing else missing: the rest is commit 5
     or "Left for later".

**Part 3: the `Handler` trait**

5. **`Handler::read`, `write` and `invoke` return `DmError`.** This changes:
   - in `dm-core`: the `Handler`, `NonBlockingHandler` and `AsyncHandler`
     traits, and their impls for `&T`, `&mut T`, `(M, H)`, `EmptyHandler` and
     `ChainedHandler`;
   - in `codegen`: the `HandlerAdaptor` template, which converts the legacy
     `Error` of the per-cluster traits with the bridge. Update the snapshot;
   - in `rs-matter-im`: the three functions in `invoker.rs` that call the
     handler. They convert the `DmError` back into the legacy `Error` with
     `.map_err(Into::into)`, so the rest of the IM does not change;
   - the hand-written handlers: `examples/src/bin/onoff_light_switch.rs`,
     `examples/src/bin/ota_requestor.rs`,
     `rs-matter/tests/common/e2e/im/echo_cluster.rs` and
     `rs-matter/tests/common/e2e/im/handler.rs`;
   - the two `Ok(..?)` wraps that commit 4 added around the read of a system
     attribute, in the `HandlerAdaptor` template and in `echo_cluster.rs`
     (search for "commit 5 of the `dm-core` step").

   No change in behaviour: an error goes from the legacy `Error` into `DmError`
   and back with the same code. Measure `bloat-check` on thumbv7em: the bridge
   from `Error` into `DmError` is not free, and the adaptor uses it in every
   match arm. If it costs too much, the adaptor can call it through one
   function that is not inlined.

   **Done.** What changed, and what differed from the plan:
   - In `dm-core`: the default `write` and `invoke` of `Handler` and
     `AsyncHandler`, and `EmptyHandler`, created legacy codes. Each became the
     status its legacy code was reported as: `AttributeNotFound` became
     `Status(UnsupportedAttribute)`, `CommandNotFound` became
     `Status(UnsupportedCommand)`, `EndpointNotFound` became
     `Status(UnsupportedEndpoint)`.
   - In the `HandlerAdaptor` template: `read`, `write` and `invoke` return
     `DmError`. The `_` arms (an attribute or a command the cluster does not
     have) and the write of a system attribute (`InvalidAction`) create the same
     statuses. `lifecycle` and `run` keep the legacy `Error`. The test of the
     template and the snapshot of the `UnitTesting` cluster were updated; the
     token comparison showed only these changes.
   - In `rs-matter-im` (`invoker.rs`): the three calls of the handler end with
     `.map_err(Into::into)`, with a TODO to use the `DmError` itself in the `im`
     step.
   - In the echo test handler (`echo_cluster.rs`): its own `read`, `write` and
     `invoke`, which its `Handler` impl forwards to, return `DmError` too, so
     that the read of a system attribute needs no wrap. One legacy
     `ConstraintError` there became `Status(ConstraintError)`. Its helper
     `write_attr_list` keeps the legacy `Error`, which `?` converts with the
     bridge.
   - In the two examples (`onoff_light_switch.rs`, `ota_requestor.rs`): their
     `read` returns `Status(UnsupportedAttribute)` as a `DmError`.
   - The test `AsyncHandler` (`rs-matter/tests/common/e2e/im/handler.rs`) only
     forwards, so only its signatures changed.
   - Checked with `cargo clippy` and `cargo test` on the workspace.

   **Flash, for the whole step against `main`.** `bloat-check`, with commits 1
   to 5, against `main` (90e078a2), both built the same day from paths of the
   same length:

   | | `main` | after commit 5 | difference |
   |---|---|---|---|
   | thumbv7em `.text` | 286,012 | 286,476 | +464 |
   | thumbv7em `.rodata` | 38,168 | 38,228 | +60 |
   | x86_64 `.text` | 754,775 | 754,359 | −416 |
   | x86_64 `.rodata` | 81,903 | 82,287 | +384 |

   A comparison of the functions in the two thumbv7em builds shows that most of
   the difference is the compiler inlining differently: several handler
   functions grew or shrank by 5 to 10 KB each, and these changes cancel out to
   within a few hundred bytes. The code that this step adds is small:

   | New code (thumbv7em) | Bytes | Recovered when |
   |---|---|---|
   | The IM turns the `DmError` of a handler back into the legacy `Error` (`Result::map_err`, with `From<DmError> for Error` inlined into it), in `rs-matter-im/src/invoker.rs` | 192 | the `im` step (14), when the IM uses the `DmError` itself. `From<DmError> for Error` goes when nothing converts a `DmError` into the legacy `Error` any more. |
   | `From<Error> for DmError`, for the results of the handlers in `rs-matter-dm` | 24, plus a call in each attribute and command arm of the generated `read`, `write` and `invoke` | the `dm` step (16), when the handlers in `rs-matter-dm` return `DmError` |
   | The future and drop functions for `Result<(), DmError>` | 192, against 156 for those for the legacy `Error` that went | not a cost of the transition: they replace the ones for the legacy `Error` |

   The table does not show the calls of the two bridges. They are spread over
   the handler functions, and hidden in the inlining changes above.

## The struct builders and the `ImClient` closures (step 7b, planned)

This step comes right after `dm-core`. It finishes what the `im-core` step left
(see "Left for step 7b" in its record): the build closures of `ImClient` should
return `TlvError`, as they only build a request. They cannot while the builders
that `codegen` generates for the cluster structs return the legacy `Error`,
because a closure that fills the fields of a command calls those builders. So
the builders change first.

It was first planned as part of `dm-core`, but it does not depend on `dm-core`.
It is also mostly mechanical: the change to the builders makes hundreds of
handler tails need `Ok(..?)` (see "Handlers that end on a builder call"). In
the same PR, these would hide the changes to `dm-core`.

### Plan

1. **The builders return `TlvError`.** Change the struct builder templates in
   `codegen/src/idl/struct_out.rs` (`end`, `push` and the field setters) to
   return `TlvError`, and update their tests and the snapshots in
   `codegen/src/idl.rs`. In the same commit, wrap in `Ok(..?)` each tail that
   ends on a builder. The wraps cannot go in a commit of their own before the
   template change: while the builders still return the legacy `Error`, an
   `Ok(x?)` is a clippy warning (`needless_question_mark`), and the checks fail.
   A reviewer can look at the template change and then skim the wraps, which
   are all the same change. Measure `bloat-check` on thumbv7em, as the wraps
   cost flash.
2. **The `ImClient` closures return `TlvError`.** Change the 17 closure bounds
   in `im-core/src/client.rs` and `transport/src/proto/im.rs`, and the bound of
   the `request` closure in `codegen/src/idl/client.rs`. Update the snapshot.
3. **Remove the `TODO: Ok(..?)` wraps** around closures that end on a builder
   call. Search for `` TODO: `Ok(..?)` ``.
4. **Make the re-export of `Error` in `im-core/src/error.rs` private**, like
   `ErrorCode`.

### From the first attempt at commit 1

Commit 1 was made once, inside the `dm-core` step, and then set aside. It is in
`git stash` as "Builders return TlvError (planned as the step after dm-core)".
It builds with the default features and passes clippy. The tests and the flash
measurement were not run yet. What was learned:

- **The count.** It took about 260 wraps, not the 218 measured before: 214 in
  `rs-matter-dm` and 4 in `rs-matter-onboard`, then 17 in the examples, the
  integration tests of `rs-matter` and the `tests` crate, which can only be
  checked once `rs-matter-dm` compiles, and then a few more that only show after
  others are fixed. Two more (`acl.rs` and `grp_key_mgmt.rs`) are in code that
  only builds without the `groups` feature, so only the `defmt` build
  (`--no-default-features --features defmt`) finds them. Of all these, 25 are
  closures given to the event emitter, and 14 are `ImClient` closures, which got
  the same `` TODO: `Ok(..?)` `` comment as the existing ones so that commit 3
  finds them.
- **How the wraps were made.** From the compiler's errors: for each "expected
  `Result<_, Error>`, found `Result<_, TlvError>`", wrap exactly the expression
  it points at in `Ok(` and `?)`. Wrap only the innermost of nested ones, build
  again, and repeat until nothing is left. Then `cargo fmt`.
- **Where that is wrong.** In a few places a `match` (or a closure) takes its
  error type from a builder call in its first arm, and a later arm returns the
  legacy `Error` (e.g. `Err(ErrorCode::ConstraintError.into())`). The compiler
  then points at the code outside, and wrapping that does not help. There, wrap
  the whole `match` in `Ok(..)` and put `?` on each arm's builder call instead
  (`binding.rs`, `icd_mgmt/lit.rs`, `ota_req.rs`), or end the closure with
  `Ok::<_, Error>(..?)` (`unit_testing.rs`, `net_comm.rs`).
- **The snapshots.** `test_unit_testing_cluster` was regenerated from
  `cluster_internal(..).to_string()`. A token by token comparison showed only
  the template change: 296 times `error::Error` became `tlv::TlvError`, and 99
  `.map_err(Into::into)` went away. `GLOBALS_OUTPUT` is formatted by hand, so
  the same edit was made in it by hand instead: there, every legacy `Error` is
  a builder's. Its other differences from the generated code, trailing commas,
  were there before and do not count, as the test compares tokens.
