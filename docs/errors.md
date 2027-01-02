# Errors in rs-matter

Each crate of `rs-matter` has an error of its own, and some have several. There is no error
that all the others convert into. This is on purpose: a `?` must not carry an error past the
code that should handle it. Where two errors do not convert, the code does not compile, and
its author has to decide what to do with the error.

- To write a cluster handler, a hook or an application, read
  [Which error to return](#which-error-to-return).
- To change `rs-matter` itself, read the rest as well.

## Which error to return

It depends on what the code does:

| The code | Returns | For |
|---|---|---|
| answers a request: a cluster handler or a hook | `DmError` | the status to answer with |
| makes a request to another node | `ImClientError` | the status which that node answered with, an invalid response, or an exchange that failed |
| runs as long as the node: `Handler::run`, a `UserTask`, a driver of `rs-matter-stack` | `RunError` | nothing: it ends the node, so log what failed before you return it |
| sends and receives packets: UDP, TCP, BTP, PAFTP, mDNS | `NetworkError` | the log |
| stores data: a `KvBlobStore` | `PersistError` | whether the storage is full, the buffer is too small, or the access failed |
| is an application | its own, or e.g. `anyhow::Error` | see [Applications](#applications) |

### Cluster handlers

A handler fails with the status that its peer gets:

```rust
// A status of the Interaction Model
Err(ImStatusErrorCode::ConstraintError.into())

// A status that only this cluster has. `StatusCodeEnum` is generated
Err(StatusCodeEnum::InvalidURL.into())
```

A `?` on a `TlvError` blames the peer for its data, see
[The status of a TLV error](#the-status-of-a-tlv-error). This is right for the fields of the
request. It is wrong for TLV that the node has stored itself, so handle that error, or turn it
into a status such as `Failure`.

A handler that asks another node gets an `ImClientError`, which does not convert into
`DmError`. The status of the other node is rarely the right one for the peer of the handler.

### Hooks

A hook is a trait that an application or a platform implements and that a cluster handler
calls, whether or not its name ends with `Hooks`: `FanControlHooks`, `WifiDiag`, `NetCtl`.

1. **A hook returns `DmError`.** The handler answers the peer with it, so the hook picks the
   status. A hook whose error is only logged returns `DmError` too, e.g. `LevelControlHooks`.
2. **A hook has its own error only for an outcome that neither an IM status nor a status of the
   cluster can express.** There are three:
   - `NetCtlError`: a networking status, and a caller without a peer
   - `ModeChangeError`: a status code with a text, in the response
   - `OtaError`: the end of a transfer
3. **A function returns an error type: not a bare code, and not `()`.** An error can have a
   source, a backtrace and the place where it happened, and a code cannot.

The errors of a platform do not convert into `DmError`, so a hook cannot pass one on by
mistake.

### Clients

`ImClientError` has the status of the peer. The status of a cluster has a name only in that
cluster, so it is looked up in the generated enum:

```rust
match err.code().cluster_status().and_then(StatusCode::from_cluster_status) {
    Some(StatusCode::WindowNotOpen) => Ok(()), // closed already
    _ => Err(err),
}
```

`ImClientError::is_peer_unresponsive` tells a peer that does not answer from one that refuses.

`ImError` is the part of `ImClientError` that is read from the response. An application sees it
when one request has several answers, e.g. one per attribute.

### Applications

An application meets the errors of many crates in one function, e.g. in its `main`.

- With `std`, `anyhow` takes them all, as each one implements `core::error::Error`. The
  examples and the tests do this. To get the code back, use `downcast_ref`:

  ```rust
  err.downcast_ref().map(TransportError::code) == Some(TransportErrorCode::TxTimeout)
  ```
- Without it, each task can return the error of what it runs, as in `bloat-check`. An
  application that needs a common error can define one with
  [`error_type!`](#defining-an-error).

## The errors

| Crate | Error | For |
|---|---|---|
| `utils` | `BufferError`, `Base38Error` | the read and write buffers, and base38 |
| `tlv` | `TlvError` | reading and writing TLV |
| `crypto` | `CryptoError` | the crypto operations, with any backend |
| `cert` | `CertError` | certificates, CSRs and certification declarations |
| `pairing` | `PairingError` | QR codes and manual pairing codes |
| `im-core` | `ImError` | the response of a peer |
| `dm-core` | `DmError` | the cluster handlers and their hooks |
| | `RunError` | what runs as long as the node |
| | `PersistError` | the storage |
| | `EventError` | emitting an event |
| `node-core` | `FabricError` | the fabrics, their groups and keys, and the ACL |
| | `FailSafeError` | the fail-safe |
| | `NetworksError` | the stored Wi-Fi and Thread networks |
| | `HandoverError` | moving a commissioning from one node to another |
| `transport` | `NetworkError` | the networks and mDNS. It never reaches an exchange |
| | `PacketError` | the message headers. The transport logs the packet and drops it |
| | `TransportError` | one exchange |
| | `ImClientError` | a request to another node |
| `sc` | `ScError` | CASE, PASE and the other Secure Channel messages |
| | `CommWindowError` | opening a commissioning window |
| `bdx` | `BdxError` | a BDX transfer |
| `onboard` | `CommissionError` | commissioning a device |
| `im` | `InteractionError` | internal: what ends an interaction |
| `dm` | `NetCtlError` | the network controllers |
| | `OtaError` | OTA images |

`node`, `respond` and `stack` return the errors of the crates below them.

## Where errors are handled

An error is handled by the first caller that can do something about it. Until then it is
passed on as it is.

- **In a cluster handler**, it becomes the status of the command or attribute. An event that
  cannot be emitted is logged, and does not fail what it reports. So `EventError` does not
  convert into `DmError`.
- **In `rs-matter-im`**, a request that cannot be parsed is answered with `INVALID_ACTION`. A
  path that fails gets its status in the response, and the other paths go on.
- **`InteractionModel::handle` and `ExchangeHandler::handle`** return only the error of the
  exchange: a message that could not be sent or received, or a session that is gone. A handler
  of an exchange answers its peer itself.
- **In CASE and PASE**, one place tells the peer that the handshake failed.
- **In the transport**, a packet that cannot be decoded is dropped, and the exchanges go on.
- **In `rs-matter-onboard`**, one place rolls the device back when the commissioning fails.

### Two codes of `DmError` that are not a status

- `TlvNoSpace` means that the response does not fit in the message. When reading, the IM then
  sends what it has, and calls the handler again for the next message. So a handler must pass
  this error on, and must not turn it into a status.
- `NoTransaction` means that the session of the request is gone. Nobody can be answered, so the
  IM ends the request.

`Status(ConstraintError)` has a second meaning when the IM reads a list item by item: it is the
end of the list.

### The status of a TLV error

The handler does not pick it. The IM does, as it depends on the operation:

| Operation | TLV code | Status |
|---|---|---|
| invoke | `TlvMalformed`, `TlvTypeMismatch`, `TlvNotFound`, `TlvUnexpectedNull` | `INVALID_COMMAND`: a field is missing, or does not have its type |
| invoke | `TlvInvalidValue`, `TlvCapacityExceeded` | `CONSTRAINT_ERROR`: e.g. an undefined enum value, or a string that is too long |
| write | any but `TlvNoSpace` | `CONSTRAINT_ERROR` |
| read | any but `TlvNoSpace` | `FAILURE`: a read only decodes what the node has stored |

A handler converts the error itself in two cases: the specification of the cluster asks for
another status, or the handler stores less than the specification allows. The second one is
e.g. `RESOURCE_EXHAUSTED`.

## Conversions

Two errors do not convert into each other by default. So when a `?` does not compile, there are
three choices, in this order:

1. **Handle the error.** Answer the peer, try something else, or log it and go on.
2. **Return it as it is.** A function that does nothing but crypto returns `CryptoError`.
3. **Map it by hand**, where it does end the operation. A comment says why, unless the
   documentation of the code already does:

   ```rust
   // Not sent: after a restart, its counter could be used again
   .map_err(|e| e.convert(TransportErrorCode::Persist))?
   ```

The same mapping in more than a handful of places is a sign that the errors are split wrongly.
Often the functions below should return their own error, or an error is missing. Without
`PacketError`, about 40 places in the message headers would map a `BufferError`.

### When to add a `From`

Only if a `?` with it is right in every function that returns the target error, also in those
not written yet. Two kinds pass this test:

- **All errors of the target are handled in one way, in one place.** E.g. `TransportError`,
  `TlvError` and `CryptoError` convert into `ScError`, as each of them ends the handshake.
- **The target is the answer to the peer**, and each code of the source has one status that is
  right for every handler. E.g. `PersistError` converts into `DmError`.

These do not pass it:

| No conversion from | into | because |
|---|---|---|
| `TlvError`, `ImError`, `DmError` | `TransportError` | they belong in the reply, and a `?` would end the exchange without one |
| `CryptoError`, `PersistError`, `BufferError` | `TransportError` | they end an exchange in a few places only |
| `TransportError`, `ImClientError`, `ScError` | `DmError` | they are about another node, and the handler picks the status for its own peer |
| `NetworkError`, `PacketError` | `TransportError` | the transport handles them, and the exchanges go on |
| `NetCtlError`, `CommWindowError` | `DmError` | some commands have a better answer for them than `FAILURE` |
| `DmError`, `TlvError` | `InteractionError` | the right answer depends on the place, so there is a function for each |
| `CertError` | `ScError` | see `not_authenticated` in `rs-matter-sc` |
| `ScStatusErrorCode`, `BdxStatusErrorCode` | `ScError`, `BdxError` | it would say that the peer has sent this status |

## Defining an error

```rust
rs_matter_utils::error_type!(
    /// The error of a request to another node.
    pub ImClientError, ImClientErrorCode
);
```

This makes a newtype over the generic `Error<ImClientErrorCode>` of `rs-matter-utils`. It has to
be a newtype: Rust does not allow a crate to implement `From` between two `Error<_>` types, as
`Error` is of another crate. The newtype dereferences to the `Error` inside.

A conversion that passes the test above is written with `error_from!`:

```rust
// Converts the code with `From<TransportErrorCode> for ImClientErrorCode`
rs_matter_utils::error_from!(TransportError => ImClientError);

// Converts the code with the given body
rs_matter_utils::error_from!(DmError => RunError, |err| err.convert(RunErrorCode::Failed).into());
```

Do not write such a `From` by hand. The macro and `convert` keep the original error as the
source, and record the place of the conversion, see
[Finding out where an error happened](#finding-out-where-an-error-happened).

### The codes

- **A code exists for a caller.** If a caller could act on the difference between two failures,
  they are two codes. If no caller could, they are one code, and the log has the details.
- **A code says what happened, not who caused it.** A crate often cannot tell whether an input
  came from the peer, from the storage or from the node itself. The caller can.
- **A failure that only a bug can cause gets no code.** It is an `unwrap!`. But never panic on
  data that comes from the storage, or that a peer can reach: that would be a boot loop, or a
  way to reboot the node from outside.
- **A code takes one byte**, see the next section.

## Keeping flash small

Errors are returned and converted with `?` in hundreds of places. So the form and the values of
a code have a large effect on flash. There are two patterns for the codes that are used in many
places. Other codes can have any form.

### One byte

One variant holds another code, and all the others are flat:

```rust
pub enum ScErrorCode {
    Transport(TransportErrorCode),
    StatusBusy,
    StatusNoSharedTrustRoots,
    // ... the other codes, none of which holds anything
}
```

The compiler stores the code inside as it is, and gives the flat variants values which that code
does not use. This works if:

- **Only one variant holds a code.** With two, the enum takes two bytes.
- **The code inside takes one byte.**
- **The enum itself has no `#[repr(u8)]`.** With it, there is always a byte for the variant.
- **There are not too many flat variants.** They have to fit into the values which the code
  inside leaves free. `ImStatusErrorCode` leaves room for 123.

The second byte is not free: every `?` then sets and keeps two values. A
`Status(ScStatusErrorCode)` next to `Transport(..)` in `ScErrorCode` took 944 bytes on
thumbv7em.

So an error that needs the codes of two others holds one of them, and lists the codes of the
other one by one, with a prefix. List the shorter one.

| Code | Holds | Flat |
|---|---|---|
| `DmErrorCode` | `Status(ImStatusErrorCode)` | the TLV codes as `Tlv..`, `NoTransaction`, and the 15 status codes of a cluster |
| `ImErrorCode` | `Status(ImStatusErrorCode)` | `InvalidResponse`, and the 15 status codes of a cluster |
| `ImClientErrorCode` | `Status(ImStatusErrorCode)` | those of `ImErrorCode`, those of `TransportErrorCode` as `Transport..`, and `Session` |
| `InteractionErrorCode` | `Status(ImStatusErrorCode)` | those of `TransportErrorCode` as `Transport..` |
| `ScErrorCode` | `Transport(TransportErrorCode)` | the statuses of the peer as `Status..`, and its own |
| `FailSafeErrorCode` | `Fabric(FabricErrorCode)` | its own |
| `NetworksErrorCode` | `Persist(PersistErrorCode)` | its own |
| `HandoverErrorCode` | `FailSafe(FailSafeErrorCode)` | its own |

Rust does not promise this layout, so each of them has a test, `code_is_one_byte`.

The status codes of a cluster are flat for the same reason. `ClusterSpecific02` says nothing, so
use the generated enum of the cluster instead.

Two codes are bigger, as they are used in a few places only: `BdxErrorCode` takes four bytes, and
`CommissionErrorCode` two.

### Free conversions

A conversion compiles to nothing if each code of the source has the same numeric value as the
code that it converts into. This needs codes that map one to one.

| From | Into | The values are the same because |
|---|---|---|
| `TlvErrorCode` | `DmErrorCode` | see the next section |
| `ImErrorCode` | `ImClientErrorCode` | the codes of `ImErrorCode` are the first ones in both, in the same order, and `Status` is the last one in both |
| `BufferErrorCode` | `PacketErrorCode` | the same order |
| `CryptoErrorCode` | `CertErrorCode` | the same order |
| the code inside | the code that holds it | it is stored as it is |

A test checks the values. Nothing else would notice: with other values the code is still
correct, only bigger.

Equal values for one conversion can make another one more expensive. So measure such a change for
all users of the code.

### The values of `DmErrorCode`

The cluster handlers convert a `TlvError` into a `DmError` in hundreds of places, so this
conversion has to be free. But `DmErrorCode` cannot set its values: that takes a
`#[repr(u8)]`, and then it would take two bytes. The compiler picks them, in the order of the
variants, from the values that no `ImStatusErrorCode` has:

| Value | Used by |
|---|---|
| `0x01` | `ImStatusErrorCode::Failure` |
| `0x02`-`0x08` | the codes of `TlvErrorCode`, and the same ones in `DmErrorCode` |
| `0x0A` and up | the codes of `DmErrorCode` after `Status` |
| `0x7D`-`0xD1` | the other codes of `ImStatusErrorCode`, as in the specification |

So these rules apply:

- `DmErrorCode` lists the TLV codes first, in the order of `TlvErrorCode`.
- `TlvErrorCode` has explicit values, from `0x02`, in the order of its variants.
- `ImStatusErrorCode` has `#[repr(u8)]`. Without it, older compilers pick values from `0xD2`.
- The other codes of `DmErrorCode` come after `Status`. Their values do not matter.

The test `tlv_codes_keep_their_values` checks the result. CI also runs it with the oldest Rust
version that `rs-matter` supports, as another compiler could pick other values.

### Other ways to save flash

- **Keep a conversion in one copy.** A function that generic or async code calls is copied into
  each caller. `#[inline(never)]` on a function that matches on a code can save a few hundred
  bytes. Measure it.
- **Avoid a `match` on an enum with gaps in its values**, such as `ImStatusErrorCode`. It
  compiles to many comparisons. A table of pairs is smaller.
- **Convert once.** Where a function gets the same error from many `?`, let an inner function
  return that error, and convert its result.

To measure, build `bloat-check` with `cargo build --release` before and after, and compare
`size -A`. Build both from paths of the same length, as the source paths are a part of the
image. Even with the same code, the result can vary by 100 to 200 bytes.

## Finding out where an error happened

| Features | What `Debug` prints |
|---|---|
| none | the code |
| `error-location` | the code, where the error was created, and where it was converted |
| `backtrace`, with `alloc` | the code, and the error that it was converted from |
| `backtrace`, with `std` | the same, each with its backtrace, if `RUST_BACKTRACE` is set |

`Display` leaves out the places and the backtraces. So log an error with `{:?}`.

### `error-location`

It is for targets without a backtrace. The error records up to four places:

```text
Error::InvalidFormat at rs-matter-tlv/src/read.rs:992:28, via rs-matter-cert/src/lib.rs:643:12
```

Here, a `TlvError` was created in `rs-matter-tlv`, and a `?` in `rs-matter-cert` converted it
into a `CertError`.

It takes a lot of flash, so use it for debugging only. The features `max-error-locations-1` to
`max-error-locations-3` record fewer places. On thumbv7em, `bloat-check` grows by about 79 KB
with one place, and by about 147 KB with four.

`map_err(Into::into)` records a line in `core`. Use `?` or `map_err(|e| e.into())` instead.

### What to log

An error is logged once, where it is handled: where it becomes a status, a dropped message or a
failed step. It is not logged at each `?`, nor at each conversion.

There are two exceptions:

- **A conversion that loses the cause**, e.g. an error of `mbedtls` that becomes an
  `InvalidInput`: a `debug!` with the original error.
- **A `RunError`**: it does not hold the cause, so log that before you return it.

The level depends on who caused the failure:

| Cause | Level |
|---|---|
| the node itself, e.g. it has no memory | `warn!` or `error!` |
| a peer, and it ends a handshake or a commissioning | `warn!`, once |
| a peer, for a path of a request or a message that is dropped | `debug!`, as the peer decides how often this happens |
| nobody, e.g. the end of a list, or `NoSpace` for a long response | none |

The IM logs a path with `warn!` if its status is `FAILURE`, as the node then had no better
answer.

## Changing the generated code

`rs-matter-codegen` generates the handler traits, which return `DmError`, the builders, which
return `TlvError`, and the clients, which return the error of their `ImClient`. A change to a
template also changes the snapshot in `rs-matter-codegen/src/idl.rs` (`TOKEN_STREAM_OUTPUT`). To
update it, have `test_unit_testing_cluster` write `cluster_internal(..).to_string()` to a file.
Before you put that in, format the old and the new one with `rustfmt` and compare them: every
difference should come from the change to the template.

A handler that ends with a call of a builder needs `Ok(..?)`, as `?` converts an error, but the
last expression of a function has to have the right type already:

```rust
Ok(builder.field(1)?.end()?)
```
