/*
 *
 *    Copyright (c) 2023-2026 Project CHIP Authors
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

//! This module provides the key-value BLOB store traits used throughout `rs-matter` for persistence, as well as some implementations for those.

use cfg_if::cfg_if;

use crate::tlv::{FromTLV, TLVElement, TLVTag, TlvError, TlvErrorCode, ToTLV};
use crate::utils::cell::RefCell;
use crate::utils::error::{Error, ErrorCode};
use crate::utils::storage::WriteBuf;
use crate::utils::sync::blocking::Mutex;
use crate::utils::sync::{MaybeSend, MaybeSendSync};
use crate::Loggable;

#[cfg(feature = "std")]
pub use fileio::*;
#[cfg(feature = "std")]
pub use mem::*;

cfg_if! {
    if #[cfg(feature = "kv-blob-store-65536")] {
        /// The size (in bytes) of the scratch buffer used by the key-value
        /// persistence machinery for (de)serializing BLOBs. This is the buffer
        /// owned by [`Matter`](crate::Matter) and recombined with the user's
        /// raw [`KvBlobStore`] by [`Matter::kv`](crate::Matter::kv) into a full
        /// [`KvBlobStoreAccess`].
        pub const KV_BUF_SIZE: usize = 65536;
    } else if #[cfg(feature = "kv-blob-store-32768")] {
        /// The size (in bytes) of the scratch buffer used by the key-value
        /// persistence machinery for (de)serializing BLOBs.
        pub const KV_BUF_SIZE: usize = 32768;
    } else if #[cfg(feature = "kv-blob-store-16384")] {
        /// The size (in bytes) of the scratch buffer used by the key-value
        /// persistence machinery for (de)serializing BLOBs.
        pub const KV_BUF_SIZE: usize = 16384;
    } else if #[cfg(feature = "kv-blob-store-8192")] {
        /// The size (in bytes) of the scratch buffer used by the key-value
        /// persistence machinery for (de)serializing BLOBs.
        pub const KV_BUF_SIZE: usize = 8192;
    } else if #[cfg(feature = "kv-blob-store-2048")] {
        /// The size (in bytes) of the scratch buffer used by the key-value
        /// persistence machinery for (de)serializing BLOBs.
        pub const KV_BUF_SIZE: usize = 2048;
    } else if #[cfg(feature = "kv-blob-store-1024")] {
        /// The size (in bytes) of the scratch buffer used by the key-value
        /// persistence machinery for (de)serializing BLOBs.
        pub const KV_BUF_SIZE: usize = 1024;
    } else { // Default (`kv-blob-store-4096`)
        /// The size (in bytes) of the scratch buffer used by the key-value
        /// persistence machinery for (de)serializing BLOBs.
        pub const KV_BUF_SIZE: usize = 4096;
    }
}

/// The first key available for the vendor-specific data.
pub const VENDOR_KEYS_START: u16 = 0x1000;

/// The key range reserved for fabrics (256 keys).
pub const FABRIC_KEYS_START: u16 = 0;

/// The key used for storing the basic info settings.
pub const BASIC_INFO_KEY: u16 = FABRIC_KEYS_START + 256;

/// The key used for storing the events epoch number.
pub const EVENT_EPOCH_KEY: u16 = BASIC_INFO_KEY + 1;

/// The key used for storing the wireless networks state.
pub const NETWORKS_KEY: u16 = EVENT_EPOCH_KEY + 1;

/// The key used for storing all UserLabel `LabelList` data across every
/// endpoint that hosts the UserLabel cluster.
pub const USER_LABELS_KEY: u16 = NETWORKS_KEY + 1;

/// The key used for storing all Binding entries across every
/// endpoint+fabric pair that hosts the Binding cluster.
pub const BINDINGS_KEY: u16 = USER_LABELS_KEY + 1;

/// The key used for storing the Last-Known-Good UTC Time value
/// (Matter Core spec). A single u64 Matter-epoch microseconds
/// payload, updated synchronously from
/// [`crate::Matter::set_utc_time`].
pub const LKG_UTC_KEY: u16 = BINDINGS_KEY + 1;

/// The key used for storing the Trusted Time Source configured by
/// the `SetTrustedTimeSource` command (Matter Core spec).
/// A [`TrustedTimeSource`](crate::clusters::time_sync::TrustedTimeSource)
/// TLV struct, updated synchronously from [`crate::Matter::set_trusted_time_source`].
/// The key is absent on disk when no trusted source is configured.
pub const TRUSTED_TIME_SOURCE_KEY: u16 = LKG_UTC_KEY + 1;

/// The key used for storing the entire Scenes Management cluster
/// state (scene table + per-fabric `CurrentScene`) as a single TLV
/// blob. Re-persisted on every successful mutation.
pub const SCENES_KEY: u16 = TRUSTED_TIME_SOURCE_KEY + 1;

/// The key used for storing the OTA Requestor's `DefaultOTAProviders` list
/// (at most one entry per fabric) as a single TLV blob. Re-persisted on every
/// successful write. Providers learned transiently via `AnnounceOTAProvider`
/// are **not** persisted.
pub const OTA_PROVIDERS_KEY: u16 = SCENES_KEY + 1;

/// The key used for storing the ICD Management cluster's `RegisteredClients`
/// list (across all fabrics) as a single TLV blob. Re-persisted on every
/// successful registration change.
pub const ICD_REGISTERED_CLIENTS_KEY: u16 = OTA_PROVIDERS_KEY + 1;

/// The key used for storing the ICD Check-In counter's epoch boundary (a 4-byte
/// little-endian value). Written only when a new epoch is crossed, so a restart
/// resumes past every counter value the previous run may have used.
pub const ICD_CHECK_IN_COUNTER_KEY: u16 = ICD_REGISTERED_CLIENTS_KEY + 1;

/// The key used for storing the CASE session resumption cache — a
/// single TLV blob holding up to
/// [`MAX_RESUMPTION_RECORDS`](crate::sc::case::MAX_RESUMPTION_RECORDS)
/// entries. Re-persisted by the background snapshot task whenever the
/// in-memory cache diverges from what was last written.
pub const CASE_RESUMPTION_KEY: u16 = ICD_CHECK_IN_COUNTER_KEY + 1;

/// The key used for storing the TimeSynchronization cluster's `TimeZone` +
/// `DSTOffset` lists (both `nonVolatile` quality per the Matter Core spec) as
/// a single TLV blob. See
/// [`TimeZoneStore`](crate::clusters::time_sync::TimeZoneStore).
pub const TIME_ZONE_KEY: u16 = CASE_RESUMPTION_KEY + 1;

/// The key used for storing the Global Group Encrypted Data Message Counter's
/// epoch boundary (a 4-byte little-endian value). Written only when a new
/// epoch is crossed, so a restart resumes past every counter value the
/// previous run may have used - otherwise peers tracking us in their group
/// counter store would drop our post-restart group messages as replays.
///
/// NOTE: the key is reserved unconditionally (not behind the `groups`
/// feature), so that a device's key layout never depends on which Cargo
/// features it was built with.
pub const GROUP_DATA_COUNTER_KEY: u16 = TIME_ZONE_KEY + 1;

/// The node's reboot counter, backing `GeneralDiagnostics::RebootCount`.
pub const REBOOT_COUNT_KEY: u16 = GROUP_DATA_COUNTER_KEY + 1;

/// The node's operational hours, backing
/// `GeneralDiagnostics::TotalOperationalHours`.
pub const OPERATIONAL_HOURS_KEY: u16 = REBOOT_COUNT_KEY + 1;

/// The software version the node ran at its last boot, so that the OTA
/// Requestor can tell a new one started: its `VersionApplied` event.
pub const RUNNING_VERSION_KEY: u16 = OPERATIONAL_HOURS_KEY + 1;

/// The key used for storing the first index tried for the next added fabric.
pub const NEXT_FABRIC_INDEX_KEY: u16 = RUNNING_VERSION_KEY + 1;

/// The first key past the singleton keys above - i.e. the next free slot for
/// a *new* singleton key.
///
/// Only used by [`SINGLETON_KEYS_FIT`] to prove that the singleton block has
/// not grown into [`PERSISTENT_SUBSCRIPTIONS_START`]; bump the key it is
/// derived from whenever a singleton is added.
const SINGLETON_KEYS_END: u16 = NEXT_FABRIC_INDEX_KEY + 1;

/// The first key of the range reserved for persisted subscriptions.
///
/// Each persisted subscription occupies its own key
/// (`PERSISTENT_SUBSCRIPTIONS_START + slot`), so that a single record never grows
/// the value beyond one subscribe request (already bounded to one RX packet,
/// comfortably under the ~4 KiB per-value cap that some MCU key-value backends
/// impose). The range runs up to (but not including)
/// [`PERSISTENT_SUBSCRIPTIONS_END`].
///
/// IMPORTANT: the range is carved *downwards* from the top of the rs-matter
/// key space, deliberately *not* derived from the singleton keys below it.
/// Deriving it from those would mean that adding (or feature-gating) any
/// singleton key silently shifts every persisted subscription onto a different
/// key, so a device upgrading to a newer firmware would read another record's
/// bytes - or would lose its subscriptions. New singleton keys therefore grow
/// *into the gap* below this anchor, and [`SINGLETON_KEYS_FIT`] turns
/// exhausting that gap into a compile error rather than silent corruption.
pub const PERSISTENT_SUBSCRIPTIONS_START: u16 =
    PERSISTENT_SUBSCRIPTIONS_END - MAX_PERSISTED_SUBSCRIPTIONS as u16;

/// The first key past the range reserved for persisted subscriptions - i.e.
/// the top of the rs-matter key space, where the vendor keys begin.
pub const PERSISTENT_SUBSCRIPTIONS_END: u16 = VENDOR_KEYS_START;

/// How many persisted subscriptions the reserved range can hold.
///
/// The range is explicitly bounded (rather than running open-ended down from
/// [`PERSISTENT_SUBSCRIPTIONS_END`]) so that a `Subscriptions<N>` table sized
/// beyond it is caught at compile time instead of quietly overwriting the
/// singleton keys below.
pub const MAX_PERSISTED_SUBSCRIPTIONS: usize = 2048;

/// Compile-time proof that the singleton keys have not grown into the
/// persisted-subscription range.
///
/// If adding a singleton key ever breaks this, do NOT make room by shrinking
/// [`MAX_PERSISTED_SUBSCRIPTIONS`] or by moving [`VENDOR_KEYS_START`] - either
/// relocates [`PERSISTENT_SUBSCRIPTIONS_START`], and with it every
/// subscription an earlier firmware already persisted. That is a deliberate,
/// breaking key-layout migration, not a constant tweak.
// `::core::assert!` rather than the crate-wide `assert!`, which maps to
// `defmt::assert!` under the `defmt` feature and is not const-callable.
const SINGLETON_KEYS_FIT: () = ::core::assert!(
    SINGLETON_KEYS_END <= PERSISTENT_SUBSCRIPTIONS_START,
    "the rs-matter singleton keys have grown into the persisted-subscription range"
);

/// Compile-time proof that the persisted-subscription range has not moved.
///
/// [`PERSISTENT_SUBSCRIPTIONS_START`] is part of the on-device key layout:
/// every subscription persisted by an earlier firmware lives at
/// `PERSISTENT_SUBSCRIPTIONS_START + slot`. Deriving it from the two constants
/// above keeps the intent readable, but the result must stay pinned to the
/// value already shipped.
const SUBSCRIPTION_RANGE_PINNED: () = ::core::assert!(
    PERSISTENT_SUBSCRIPTIONS_START == 0x0800,
    "the persisted-subscription range has moved - existing devices would look for their subscriptions under the wrong keys"
);

/// Force the assertions to be evaluated.
const _: () = SINGLETON_KEYS_FIT;
const _: () = SUBSCRIPTION_RANGE_PINNED;

rs_matter_utils::error_type!(
    /// The error of a `KvBlobStore`, and of storing or loading a value with
    /// `Persist`.
    pub PersistError, PersistErrorCode
);

/// The errors of a `KvBlobStore`, and of storing or loading a value with
/// `Persist`.
///
/// A `KvBlobStore` returns only `NoSpace`, `BufferTooSmall` and `Io`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum PersistErrorCode {
    // TODO: Until the legacy `ErrorCode` is gone, each code is written as the
    // value of the legacy code it maps to, so that the bridge below compiles to
    // nothing. The test `code_values` below checks the values. When the bridge
    // goes, remove the values.
    //
    // `NoSpace` maps to the legacy `ResourceExhausted`, not to the legacy
    // `NoSpace`: a cluster handler that returns the legacy `NoSpace` has its
    // reply split into chunks by the Interaction Model.
    /// The storage has no room for the value.
    NoSpace = ErrorCode::ResourceExhausted as u8,
    /// The value is larger than the buffer it is stored from or loaded into.
    BufferTooSmall = ErrorCode::BufferTooSmall as u8,
    /// The storage failed to read, write or remove, for any other reason, e.g.
    /// a failure of the device, or a corruption the storage detects itself.
    Io = ErrorCode::StdIoError as u8,
    /// The value cannot be encoded or decoded as TLV. Only from `Persist`.
    InvalidValue = ErrorCode::InvalidData as u8,
}

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `PersistError`.
impl From<PersistErrorCode> for ErrorCode {
    fn from(value: PersistErrorCode) -> Self {
        match value {
            PersistErrorCode::NoSpace => ErrorCode::ResourceExhausted,
            PersistErrorCode::BufferTooSmall => ErrorCode::BufferTooSmall,
            PersistErrorCode::Io => ErrorCode::StdIoError,
            PersistErrorCode::InvalidValue => ErrorCode::InvalidData,
        }
    }
}

// For `Persist::store_tlv` and `Persist::load_tlv`. The TLV writer runs out of
// room only in the buffer of `Persist`, which is too small for the value. Any
// other TLV error is a value that cannot be encoded or decoded.
rs_matter_utils::error_from!(TlvError => PersistError, |err| {
    let code = match err.code() {
        TlvErrorCode::NoSpace => PersistErrorCode::BufferTooSmall,
        _ => PersistErrorCode::InvalidValue,
    };

    err.convert(code).into()
});

#[cfg(feature = "std")]
impl From<std::io::Error> for PersistError {
    rs_matter_utils::__error_track_caller! {
        fn from(err: std::io::Error) -> Self {
            crate::utils::error::Error2::new_with_source(PersistErrorCode::Io, err).into()
        }
    }
}

/// A trait representing a key-value BLOB storage.
///
/// NOTE: For now, the trait is deliberately modeled as non-async, so that it can be used from
/// regular `Handler` non-async instances so as to avoid code bloat due to too much async handlers.
///
/// However, this might change in future once/if rustc starts to optimize the generated async code a bit better.
pub trait KvBlobStore {
    /// Load a BLOB with the specified key from the storage.
    ///
    /// # Arguments
    /// - `key` - the key of the BLOB
    /// - `buf` - a buffer that the `KvBlobStore` implementation might use for its own purposes
    ///
    /// # Returns
    /// - `Ok(Some(&[u8]))` if the BLOB was successfully loaded,
    /// - `Ok(None)` if the BLOB with the specified key does not exist,
    /// - `Err` if an error occurred during loading.
    fn load<'a>(&mut self, key: u16, buf: &'a mut [u8]) -> Result<Option<&'a [u8]>, PersistError>;

    /// Store a BLOB with the specified key in the storage.
    ///
    /// # Arguments
    /// - `key` - the key of the BLOB
    /// - `data` - the data to store
    /// - `buf` - a buffer that the `KvBlobStore` implementation might use for its own purposes
    ///
    /// # Returns
    /// - `Ok(())` if the BLOB was successfully stored,
    /// - `Err` if an error occurred during storing.
    fn store(&mut self, key: u16, data: &[u8], buf: &mut [u8]) -> Result<(), PersistError>;

    /// Remove a BLOB with the specified key from the storage.
    ///
    /// # Arguments
    /// - `key` - the key of the BLOB
    /// - `buf` - a buffer that the `KvBlobStore` implementation might use for its own purposes
    ///
    /// # Returns
    /// - `Ok(())` if the BLOB was successfully removed or did not exist
    /// - `Err` if an error occurred during removing.
    fn remove(&mut self, key: u16, buf: &mut [u8]) -> Result<(), PersistError>;
}

impl<T> KvBlobStore for &mut T
where
    T: KvBlobStore,
{
    fn load<'a>(&mut self, key: u16, buf: &'a mut [u8]) -> Result<Option<&'a [u8]>, PersistError> {
        T::load(self, key, buf)
    }

    fn store(&mut self, key: u16, data: &[u8], buf: &mut [u8]) -> Result<(), PersistError> {
        T::store(self, key, data, buf)
    }

    fn remove(&mut self, key: u16, buf: &mut [u8]) -> Result<(), PersistError> {
        T::remove(self, key, buf)
    }
}

impl KvBlobStore for &mut dyn KvBlobStore {
    fn load<'a>(&mut self, key: u16, buf: &'a mut [u8]) -> Result<Option<&'a [u8]>, PersistError> {
        (**self).load(key, buf)
    }

    fn store(&mut self, key: u16, data: &[u8], buf: &mut [u8]) -> Result<(), PersistError> {
        (**self).store(key, data, buf)
    }

    fn remove(&mut self, key: u16, buf: &mut [u8]) -> Result<(), PersistError> {
        (**self).remove(key, buf)
    }
}

/// A noop implementation of the `KvBlobStore` trait.
pub struct DummyKvBlobStore;

impl KvBlobStore for DummyKvBlobStore {
    fn load<'a>(
        &mut self,
        _key: u16,
        _buf: &'a mut [u8],
    ) -> Result<Option<&'a [u8]>, PersistError> {
        Ok(None)
    }

    fn store(&mut self, _key: u16, _data: &[u8], _buf: &mut [u8]) -> Result<(), PersistError> {
        Ok(())
    }

    fn remove(&mut self, _key: u16, _buf: &mut [u8]) -> Result<(), PersistError> {
        Ok(())
    }
}

/// A trait representing access to a `KvBlobStore` instance and a buffer for its use.
pub trait KvBlobStoreAccess: MaybeSendSync {
    /// Get the `KvBlobStore` instance and buffer provided by this access.
    fn access<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut dyn KvBlobStore, &mut [u8]) -> R;
}

impl<T> KvBlobStoreAccess for &T
where
    T: KvBlobStoreAccess,
{
    fn access<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut dyn KvBlobStore, &mut [u8]) -> R,
    {
        T::access(self, f)
    }
}

/// A type alias for the `SharedKvBlobStore` used by Matter.
pub type MatterKvBlobStoreAccess<'a, S> = SharedKvBlobStore<'a, S, { KV_BUF_SIZE }>;

/// Combines a (store-only) raw [`KvBlobStore`] with a scratch buffer to present a
/// full [`KvBlobStoreAccess`].
///
/// This is the concrete type returned by [`Matter::kv`](crate::Matter::kv), where
/// the buffer is owned by [`Matter`](crate::Matter). It owns the user's raw store
/// (behind a blocking mutex for interior mutability) and borrows the buffer. The
/// buffer lock is always taken first, then the store lock, so the two-lock order
/// is consistent across all persistence paths (and single-threaded executors never
/// actually block on either).
///
/// It can also be constructed directly (e.g. in tests, or to exercise a
/// persistence-consuming API without a real store) by pairing a
/// [`DummyKvBlobStore`] with a caller-owned buffer.
pub struct SharedKvBlobStore<'a, S, const KB: usize> {
    store: Mutex<RefCell<S>>,
    buf: &'a Mutex<RefCell<[u8; KB]>>,
}

impl<'a, S, const KB: usize> SharedKvBlobStore<'a, S, KB> {
    /// Create a new access object owning `store` and borrowing `buf`.
    pub const fn new(store: S, buf: &'a Mutex<RefCell<[u8; KB]>>) -> Self {
        Self {
            store: Mutex::new(RefCell::new(store)),
            buf,
        }
    }
}

impl<S, const KB: usize> KvBlobStoreAccess for SharedKvBlobStore<'_, S, KB>
where
    S: KvBlobStore + MaybeSend,
{
    fn access<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut dyn KvBlobStore, &mut [u8]) -> R,
    {
        self.buf.lock(|cell| {
            let mut buf = cell.borrow_mut();

            self.store
                .lock(|store| f(&mut *store.borrow_mut(), &mut *buf))
        })
    }
}

/// A utility for persisting a value in a `KvBlobStore` instance.
///
/// Unless created with [`Persist::strict`], it logs and ignores the values it
/// cannot store, remove or load (the latter reading as absent), so that the
/// operation persisting them carries on.
pub struct Persist<S> {
    kvb: S,
    strict: bool,
}

impl<S> Persist<S>
where
    S: KvBlobStoreAccess,
{
    /// Create a new `Persist` instance with the given key-value store instance.
    pub const fn new(kvb: S) -> Self {
        Self { kvb, strict: false }
    }

    /// Create a new `Persist` instance with the given key-value store instance,
    /// which returns the errors of the values it cannot store, remove or load.
    pub const fn strict(kvb: S) -> Self {
        Self { kvb, strict: true }
    }

    /// Save a value in the storage with the specified key by calling the provided closure to serialize the value into a buffer.
    ///
    /// The error is the one of the closure, which the errors of the storage
    /// convert into.
    pub fn store<E, F>(&mut self, key: u16, f: F) -> Result<(), E>
    where
        E: From<PersistError> + Loggable,
        F: FnOnce(&mut [u8]) -> Result<Option<usize>, E>,
    {
        let result = self.kvb.access(|kvb, buf| {
            if !buf.is_empty() {
                // A no-op access (e.g. a dummy store with an empty buffer) skips persistence
                if let Some(len) = f(buf)? {
                    let (data, buf) = buf.split_at_mut(len);
                    kvb.store(key, data, buf)?;
                }
            }

            Ok(())
        });

        self.check(key, result)
    }

    /// Save a value that implements the `ToTLV` trait in the storage with the specified key.
    pub fn store_tlv<T: ToTLV>(&mut self, key: u16, tlv: T) -> Result<(), PersistError> {
        self.store(key, |buf| {
            let mut wb = WriteBuf::new(buf);

            tlv.to_tlv(&TLVTag::Anonymous, &mut wb)?;

            Ok(Some(wb.get_tail()))
        })
    }

    /// Load a value from the storage with the specified key by calling the
    /// provided closure to deserialize it, or `None` if there is no value under
    /// that key.
    ///
    /// The error is the one of the closure, which the errors of the storage
    /// convert into.
    pub fn load<T, E, F>(&mut self, key: u16, f: F) -> Result<Option<T>, E>
    where
        E: From<PersistError> + Loggable,
        F: FnOnce(&[u8]) -> Result<T, E>,
    {
        let strict = self.strict;

        self.kvb.access(|kvb, buf| {
            if buf.is_empty() {
                // A no-op access (e.g. a dummy store with an empty buffer) has nothing persisted
                return Ok(None);
            }

            if strict {
                kvb.load(key, buf)?.map(f).transpose()
            } else {
                Ok(load_logged(kvb, key, buf, f).ok().flatten())
            }
        })
    }

    /// Load a value that implements the `FromTLV` trait from the storage with
    /// the specified key, or `None` if there is no value under that key.
    pub fn load_tlv<T>(&mut self, key: u16) -> Result<Option<T>, PersistError>
    where
        T: for<'a> FromTLV<'a>,
    {
        self.load(key, |data| Ok(T::from_tlv(&TLVElement::new(data))?))
    }

    /// Remove the value with the specified key from the storage.
    pub fn remove(&mut self, key: u16) -> Result<(), PersistError> {
        let result = self.kvb.access(|kvb, buf| {
            if !buf.is_empty() {
                // A no-op access (e.g. a dummy store with an empty buffer) skips persistence
                kvb.remove(key, buf)?;
            }

            Ok(())
        });

        self.check(key, result)
    }

    /// Call at the end when finished with everything else
    /// No-op for now
    pub fn run(self) -> Result<(), Error> {
        // No-op for now

        Ok(())
    }

    /// Return `result` if strict, or log and ignore its error otherwise.
    fn check<E: Loggable>(&self, key: u16, result: Result<(), E>) -> Result<(), E> {
        match result {
            Err(e) if !self.strict => {
                log_unwritable(key, &e);
                Ok(())
            }
            result => result,
        }
    }
}

/// Load the BLOB under `key` from `store` and decode it with `decode`, or
/// `Ok(None)` if there is none.
///
/// A BLOB that cannot be loaded or decoded (e.g. one in a format of another
/// firmware) is logged here, leaving the caller to pick a fallback, since
/// persisted state must not stop the node from booting. The BLOB is left in
/// place, for the next store under `key` to replace.
pub fn load_logged<'a, S, E, F, T>(
    store: &mut S,
    key: u16,
    buf: &'a mut [u8],
    decode: F,
) -> Result<Option<T>, E>
where
    S: KvBlobStore + ?Sized,
    E: From<PersistError> + Loggable,
    F: FnOnce(&'a [u8]) -> Result<T, E>,
{
    let result = store
        .load(key, buf)
        .map_err(E::from)
        .and_then(|data| data.map(decode).transpose());

    if let Err(e) = &result {
        log_unreadable(key, e);
    }

    result
}

#[cold]
#[inline(never)]
fn log_unwritable<E: Loggable>(key: u16, e: &E) {
    error!(
        "Ignoring a failure to persist the value under key 0x{:x}: {:?}",
        key, e
    );
}

#[cold]
#[inline(never)]
fn log_unreadable<E: Loggable>(key: u16, e: &E) {
    error!(
        "Ignoring the persisted value under key 0x{:x}, which cannot be loaded: {:?}",
        key, e
    );
}

#[cfg(feature = "std")]
mod fileio {
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};

    use super::{KvBlobStore, PersistError, PersistErrorCode};

    extern crate std;

    /// An implementation of the `KvBlobStore` trait that stores the BLOBs in a directory.
    ///
    /// The BLOBs are stored in files named after the keys in the specified directory.
    #[derive(Debug, Clone)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct DirKvBlobStore(
        #[cfg_attr(feature = "defmt", defmt(Debug2Format))] std::path::PathBuf,
    );

    impl DirKvBlobStore {
        /// Create a new `DirKvBlobStore` instance, which will persist
        /// its settings in `<tmp-dir>/rs-matter`.
        pub fn new_default() -> Self {
            Self(std::env::temp_dir().join("rs-matter"))
        }

        /// Create a new `DirKvBlobStore` instance.
        pub const fn new(path: std::path::PathBuf) -> Self {
            Self(path)
        }

        /// Load a BLOB with the specified key from the directory.
        pub fn load(&self, key: u16, buf: &mut [u8]) -> Result<Option<usize>, PersistError> {
            let path = self.key_path(key);

            match File::open(path) {
                Ok(mut file) => {
                    let mut offset = 0;

                    loop {
                        if offset == buf.len() {
                            // The buffer is full: the blob fits only if the
                            // file ends right here
                            let mut probe = [0u8; 1];

                            if file.read(&mut probe)? != 0 {
                                Err(PersistErrorCode::BufferTooSmall)?;
                            }

                            break;
                        }

                        let len = file.read(&mut buf[offset..])?;

                        if len == 0 {
                            break;
                        }

                        offset += len;
                    }

                    let data = &buf[..offset];

                    debug!("Key {}: loaded {}B ({:?})", key, data.len(), data);

                    Ok(Some(data.len()))
                }
                Err(_) => Ok(None),
            }
        }

        /// Store a BLOB with the specified key in the directory.
        pub fn store(&self, key: u16, data: &[u8]) -> Result<(), PersistError> {
            let path = self.key_path(key);

            std::fs::create_dir_all(unwrap!(path.parent()))?;

            let mut file = File::create(path)?;

            file.write_all(data)?;

            debug!("Key {}: stored {}B ({:?})", key, data.len(), data);

            Ok(())
        }

        /// Remove a BLOB with the specified key from the directory.
        /// If the BLOB does not exist, this method does nothing.
        pub fn remove(&self, key: u16) -> Result<(), PersistError> {
            let path = self.key_path(key);

            if std::fs::remove_file(path).is_ok() {
                debug!("Key {}: removed", key);
            }

            Ok(())
        }

        fn key_path(&self, key: u16) -> std::path::PathBuf {
            self.0.join(format!("k_{key:04x}"))
        }
    }

    impl Default for DirKvBlobStore {
        fn default() -> Self {
            Self::new_default()
        }
    }

    impl KvBlobStore for DirKvBlobStore {
        fn load<'a>(
            &mut self,
            key: u16,
            buf: &'a mut [u8],
        ) -> Result<Option<&'a [u8]>, PersistError> {
            Ok(Self::load(self, key, buf)?.map(|len| &buf[..len]))
        }

        fn store(&mut self, key: u16, data: &[u8], _buf: &mut [u8]) -> Result<(), PersistError> {
            Self::store(self, key, data)
        }

        fn remove(&mut self, key: u16, _buf: &mut [u8]) -> Result<(), PersistError> {
            Self::remove(self, key)
        }
    }

    /// An implementation of the `KvBlobStore` trait that stores all BLOBs in a single file.
    ///
    /// While the implementation is very inefficient, it is necessary when testing with the C++ SDK test harness,
    /// as it expects all data to be persisted as a single file (`/tmp/chip_kvs`).
    #[derive(Debug, Clone)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct FileKvBlobStore {
        #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
        path: std::path::PathBuf,
        #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
        blobs: Option<HashMap<u16, Vec<u8>>>,
    }

    impl FileKvBlobStore {
        /// Create a new `FileKvBlobStore` instance, which will persist its settings in `/tmp/chip_kvs`.
        pub fn new_default() -> Self {
            Self::new(PathBuf::from("/tmp/chip_kvs"))
        }

        /// Create a new `FileKvBlobStore` instance.
        pub const fn new(path: PathBuf) -> Self {
            Self { path, blobs: None }
        }

        /// Load a BLOB with the specified key from the file.
        pub fn load(&mut self, key: u16, buf: &mut [u8]) -> Result<Option<usize>, PersistError> {
            self.initialize()?;

            let blobs = self.blobs.as_ref().unwrap();

            if let Some(blob) = blobs.get(&key) {
                if blob.len() > buf.len() {
                    Err(PersistErrorCode::BufferTooSmall)?;
                }

                buf[..blob.len()].copy_from_slice(blob);

                Ok(Some(blob.len()))
            } else {
                Ok(None)
            }
        }

        /// Store a BLOB with the specified key in the directory.
        pub fn store(&mut self, key: u16, data: &[u8]) -> Result<(), PersistError> {
            self.initialize()?;

            let blobs = self.blobs.as_mut().unwrap();

            blobs.insert(key, data.to_vec());

            Self::save_all(&self.path, blobs)
        }

        /// Remove a BLOB with the specified key from the directory.
        /// If the BLOB does not exist, this method does nothing.
        pub fn remove(&mut self, key: u16) -> Result<(), PersistError> {
            self.initialize()?;

            let blobs = self.blobs.as_mut().unwrap();

            blobs.remove(&key);

            Self::save_all(&self.path, blobs)
        }

        fn initialize(&mut self) -> Result<(), PersistError> {
            if self.blobs.is_none() {
                let mut blobs = HashMap::new();

                Self::load_all(&self.path, &mut blobs)?;

                self.blobs = Some(blobs);
            }

            Ok(())
        }

        fn load_all(path: &Path, blobs: &mut HashMap<u16, Vec<u8>>) -> Result<(), PersistError> {
            if let Ok(mut file) = File::open(path) {
                loop {
                    let mut key_buf = [0; 2];

                    if file.read_exact(&mut key_buf).is_err() {
                        break;
                    }

                    let key = u16::from_le_bytes(key_buf);

                    let mut len_buf = [0; 4];

                    file.read_exact(&mut len_buf)?;

                    let len = u32::from_le_bytes(len_buf) as usize;

                    let mut data = vec![0; len];

                    file.read_exact(&mut data)?;

                    blobs.insert(key, data);
                }
            }

            Ok(())
        }

        fn save_all(path: &Path, blobs: &HashMap<u16, Vec<u8>>) -> Result<(), PersistError> {
            let mut file = File::create(path)?;

            for (key, data) in blobs {
                file.write_all(&key.to_le_bytes())?;
                file.write_all(&(data.len() as u32).to_le_bytes())?;
                file.write_all(data)?;
            }

            Ok(())
        }
    }

    impl Default for FileKvBlobStore {
        fn default() -> Self {
            Self::new_default()
        }
    }

    impl KvBlobStore for FileKvBlobStore {
        fn load<'a>(
            &mut self,
            key: u16,
            buf: &'a mut [u8],
        ) -> Result<Option<&'a [u8]>, PersistError> {
            Ok(Self::load(self, key, buf)?.map(|len| &buf[..len]))
        }

        fn store(&mut self, key: u16, data: &[u8], _buf: &mut [u8]) -> Result<(), PersistError> {
            Self::store(self, key, data)
        }

        fn remove(&mut self, key: u16, _buf: &mut [u8]) -> Result<(), PersistError> {
            Self::remove(self, key)
        }
    }
}

#[cfg(feature = "std")]
mod mem {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::vec::Vec;

    use super::{KvBlobStore, KvBlobStoreAccess, PersistError, PersistErrorCode};

    /// An in-memory `KvBlobStore`, for tests.
    ///
    /// Its clones share the stored values, so that a value stored through one
    /// clone can be read back, or checked, through another.
    #[derive(Clone, Default)]
    pub struct MemKvBlobStore {
        blobs: Arc<Mutex<BTreeMap<u16, Vec<u8>>>>,
    }

    impl MemKvBlobStore {
        /// Create a new, empty store.
        pub fn new() -> Self {
            Self::default()
        }

        /// Whether a value is stored under `key`.
        pub fn contains_key(&self, key: u16) -> bool {
            self.blobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&key)
        }

        /// The number of stored values.
        pub fn len(&self) -> usize {
            self.blobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
        }

        /// Whether the store is empty.
        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }
    }

    impl KvBlobStore for MemKvBlobStore {
        fn load<'a>(
            &mut self,
            key: u16,
            buf: &'a mut [u8],
        ) -> Result<Option<&'a [u8]>, PersistError> {
            let blobs = self.blobs.lock().unwrap_or_else(PoisonError::into_inner);

            let Some(data) = blobs.get(&key) else {
                return Ok(None);
            };

            let dst = buf
                .get_mut(..data.len())
                .ok_or(PersistErrorCode::BufferTooSmall)?;
            dst.copy_from_slice(data);

            Ok(Some(dst))
        }

        fn store(&mut self, key: u16, data: &[u8], _buf: &mut [u8]) -> Result<(), PersistError> {
            self.blobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key, data.to_vec());

            Ok(())
        }

        fn remove(&mut self, key: u16, _buf: &mut [u8]) -> Result<(), PersistError> {
            self.blobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);

            Ok(())
        }
    }

    /// A `KvBlobStoreAccess` over a [`MemKvBlobStore`], with a scratch buffer
    /// of its own, for tests.
    pub struct MemKv {
        store: Mutex<MemKvBlobStore>,
        buf: Mutex<Vec<u8>>,
    }

    impl MemKv {
        /// Create a new access over `store`.
        pub fn new(store: MemKvBlobStore) -> Self {
            Self {
                store: Mutex::new(store),
                buf: Mutex::new(std::vec![0; 8192]),
            }
        }
    }

    impl KvBlobStoreAccess for MemKv {
        fn access<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&mut dyn KvBlobStore, &mut [u8]) -> R,
        {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let mut buf = self.buf.lock().unwrap_or_else(PoisonError::into_inner);

            f(&mut *store, &mut buf)
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::cell::RefCell as StdRefCell;
    use std::collections::HashMap;
    use std::rc::Rc;

    use crate::tlv::{FromTLV, TLVElement, TLVTag, ToTLV};
    use crate::utils::cell::RefCell;
    use crate::utils::error::{Error, ErrorCode};
    use crate::utils::sync::blocking::Mutex;

    use super::{
        DummyKvBlobStore, KvBlobStore, KvBlobStoreAccess, Persist, PersistError, PersistErrorCode,
        SharedKvBlobStore,
    };

    /// A minimal in-memory `KvBlobStore` whose contents can be inspected
    /// from outside via the shared `Rc`.
    #[derive(Default, Clone)]
    struct MemKvBlobStore {
        blobs: Rc<StdRefCell<HashMap<u16, Vec<u8>>>>,
        /// Fail every `store` call with `NoSpace` when set.
        fail_store: bool,
    }

    impl MemKvBlobStore {
        fn get(&self, key: u16) -> Option<Vec<u8>> {
            self.blobs.borrow().get(&key).cloned()
        }

        fn len(&self) -> usize {
            self.blobs.borrow().len()
        }
    }

    impl KvBlobStore for MemKvBlobStore {
        fn load<'a>(
            &mut self,
            key: u16,
            buf: &'a mut [u8],
        ) -> Result<Option<&'a [u8]>, PersistError> {
            match self.blobs.borrow().get(&key) {
                Some(v) => {
                    if v.len() > buf.len() {
                        return Err(PersistErrorCode::BufferTooSmall.into());
                    }
                    buf[..v.len()].copy_from_slice(v);
                    Ok(Some(&buf[..v.len()]))
                }
                None => Ok(None),
            }
        }

        fn store(&mut self, key: u16, data: &[u8], _buf: &mut [u8]) -> Result<(), PersistError> {
            if self.fail_store {
                return Err(PersistErrorCode::NoSpace.into());
            }
            self.blobs.borrow_mut().insert(key, data.to_vec());
            Ok(())
        }

        fn remove(&mut self, key: u16, _buf: &mut [u8]) -> Result<(), PersistError> {
            self.blobs.borrow_mut().remove(&key);
            Ok(())
        }
    }

    /// Load `key` through the access object, copying the bytes out.
    fn load<A: KvBlobStoreAccess>(access: &A, key: u16) -> Option<Vec<u8>> {
        access.access(|kvb, buf| kvb.load(key, buf).unwrap().map(|d| d.to_vec()))
    }

    #[test]
    fn key_layout_is_pinned() {
        // Vendor keys begin right after the subscription range
        assert_eq!(
            super::PERSISTENT_SUBSCRIPTIONS_END,
            super::VENDOR_KEYS_START
        );
        assert_eq!(super::PERSISTENT_SUBSCRIPTIONS_START, 0x0800);
        assert_eq!(
            super::PERSISTENT_SUBSCRIPTIONS_END - super::PERSISTENT_SUBSCRIPTIONS_START,
            super::MAX_PERSISTED_SUBSCRIPTIONS as u16
        );

        // Singleton keys live above the fabric block and below the subscriptions
        assert_eq!(super::BASIC_INFO_KEY, 256);
        assert!(super::REBOOT_COUNT_KEY < super::PERSISTENT_SUBSCRIPTIONS_START);
        assert!(super::KV_BUF_SIZE >= 1024);
    }

    /// The values of the legacy codes, so that the bridge to the legacy `Error`
    /// compiles to nothing. See the comment on `PersistErrorCode`.
    #[test]
    fn code_values() {
        assert_eq!(PersistErrorCode::NoSpace as u8, 26);
        assert_eq!(PersistErrorCode::BufferTooSmall as u8, 12);
        assert_eq!(PersistErrorCode::Io as u8, 48);
        assert_eq!(PersistErrorCode::InvalidValue as u8, 2);
    }

    #[test]
    fn bridge_keeps_the_value() {
        for code in [
            PersistErrorCode::NoSpace,
            PersistErrorCode::BufferTooSmall,
            PersistErrorCode::Io,
            PersistErrorCode::InvalidValue,
        ] {
            assert_eq!(ErrorCode::from(code) as u8, code as u8);
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn io_error_is_io() {
        let err = PersistError::from(std::io::Error::other("disk on fire"));

        assert_eq!(err.code(), PersistErrorCode::Io);
    }

    #[test]
    fn dummy_store_is_noop() {
        let mut store = DummyKvBlobStore;
        let mut buf = [0u8; 16];

        assert!(store.load(1, &mut buf).unwrap().is_none());
        store.store(1, &[1, 2, 3], &mut buf).unwrap();
        assert!(store.load(1, &mut buf).unwrap().is_none());
        store.remove(1, &mut buf).unwrap();
        store.remove(0xffff, &mut buf).unwrap();
    }

    #[test]
    fn shared_store_access_lends_store_and_buffer() {
        let mem = MemKvBlobStore::default();
        let buf = Mutex::new(RefCell::new([0u8; 64]));
        let shared = SharedKvBlobStore::new(mem.clone(), &buf);

        shared.access(|kvb, buf| {
            assert_eq!(buf.len(), 64);
            kvb.store(7, &[0xaa, 0xbb], buf).unwrap();
        });
        assert_eq!(mem.get(7).as_deref(), Some(&[0xaa, 0xbb][..]));

        assert_eq!(load(&shared, 7).as_deref(), Some(&[0xaa, 0xbb][..]));
        assert_eq!(load(&shared, 8), None);

        // `&T` forwards `KvBlobStoreAccess`
        assert_eq!(load(&&shared, 7).as_deref(), Some(&[0xaa, 0xbb][..]));

        // The access returns the closure's value
        let n: usize = shared.access(|_, buf| buf.len() * 2);
        assert_eq!(n, 128);
    }

    #[test]
    fn mut_ref_forwarding_impls() {
        let mut mem = MemKvBlobStore::default();
        let mut buf = [0u8; 16];

        {
            let mut r: &mut MemKvBlobStore = &mut mem;
            <&mut MemKvBlobStore as KvBlobStore>::store(&mut r, 1, &[9], &mut buf).unwrap();
            assert_eq!(
                <&mut MemKvBlobStore as KvBlobStore>::load(&mut r, 1, &mut buf).unwrap(),
                Some(&[9][..])
            );
        }
        {
            let mut d: &mut dyn KvBlobStore = &mut mem;
            assert_eq!(
                <&mut dyn KvBlobStore as KvBlobStore>::load(&mut d, 1, &mut buf).unwrap(),
                Some(&[9][..])
            );
            <&mut dyn KvBlobStore as KvBlobStore>::remove(&mut d, 1, &mut buf).unwrap();
            assert_eq!(
                <&mut dyn KvBlobStore as KvBlobStore>::load(&mut d, 1, &mut buf).unwrap(),
                None
            );
        }
    }

    #[test]
    fn persist_store_closure_some_writes_prefix() {
        let mem = MemKvBlobStore::default();
        let buf = Mutex::new(RefCell::new([0u8; 32]));
        let shared = SharedKvBlobStore::new(mem.clone(), &buf);
        let mut persist = Persist::new(&shared);

        persist
            .store(0x1000, |buf| {
                assert_eq!(buf.len(), 32);
                buf[..4].copy_from_slice(&[1, 2, 3, 4]);
                // Bytes beyond the returned length are scratch and must not be stored
                buf[4] = 0xee;
                Ok::<_, PersistError>(Some(4))
            })
            .unwrap();

        assert_eq!(mem.get(0x1000).as_deref(), Some(&[1, 2, 3, 4][..]));
        assert_eq!(mem.len(), 1);
    }

    #[test]
    fn persist_store_closure_none_skips_write() {
        let mem = MemKvBlobStore::default();
        let buf = Mutex::new(RefCell::new([0u8; 32]));
        let shared = SharedKvBlobStore::new(mem.clone(), &buf);
        let mut persist = Persist::new(&shared);

        persist
            .store(5, |_| Ok::<_, PersistError>(Some(2)))
            .unwrap();
        assert!(mem.get(5).is_some());

        // `None` is "nothing to persist": the existing value stays as-is
        persist.store(5, |_| Ok::<_, PersistError>(None)).unwrap();
        assert_eq!(mem.get(5).as_deref(), Some(&[0, 0][..]));

        persist.store(6, |_| Ok::<_, PersistError>(None)).unwrap();
        assert_eq!(mem.get(6), None);
        assert_eq!(mem.len(), 1);
    }

    #[test]
    fn persist_store_propagates_errors_if_strict() {
        let mem = MemKvBlobStore::default();
        let buf = Mutex::new(RefCell::new([0u8; 32]));
        let shared = SharedKvBlobStore::new(mem.clone(), &buf);
        let mut persist = Persist::strict(&shared);

        // Serializer error
        let err = persist
            .store(1, |_| {
                Err::<Option<usize>, Error>(ErrorCode::NoSpace.into())
            })
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoSpace);
        assert_eq!(mem.len(), 0);

        // ... ignored unless strict
        Persist::new(&shared)
            .store(1, |_| {
                Err::<Option<usize>, Error>(ErrorCode::NoSpace.into())
            })
            .unwrap();
        assert_eq!(mem.len(), 0);

        // Backend error
        let failing = MemKvBlobStore {
            fail_store: true,
            ..Default::default()
        };
        let shared = SharedKvBlobStore::new(failing, &buf);
        let mut persist = Persist::strict(&shared);
        let err = persist
            .store(1, |_| Ok::<_, PersistError>(Some(1)))
            .unwrap_err();
        assert_eq!(err.code(), PersistErrorCode::NoSpace);

        // ... ignored unless strict
        Persist::new(&shared)
            .store(1, |_| Ok::<_, PersistError>(Some(1)))
            .unwrap();
    }

    #[test]
    fn persist_empty_buffer_skips_everything() {
        let mem = MemKvBlobStore::default();
        let buf = Mutex::new(RefCell::new([0u8; 0]));
        let shared = SharedKvBlobStore::new(mem.clone(), &buf);
        let mut persist = Persist::new(&shared);

        // With no scratch space the serializer is never invoked and nothing is stored
        persist
            .store(1, |_| -> Result<Option<usize>, Error> {
                panic!("serializer must not run with an empty buffer")
            })
            .unwrap();
        assert_eq!(mem.len(), 0);

        // ... and removes are skipped as well
        mem.blobs.borrow_mut().insert(1, vec![1]);
        persist.remove(1).unwrap();
        assert_eq!(mem.len(), 1);

        persist.run().unwrap();
    }

    #[test]
    fn persist_store_tlv_roundtrips_through_load() {
        #[derive(Debug, PartialEq, Eq, FromTLV, ToTLV)]
        struct Rec {
            a: u32,
            b: bool,
        }

        let mem = MemKvBlobStore::default();
        let buf = Mutex::new(RefCell::new([0u8; 64]));
        let shared = SharedKvBlobStore::new(mem.clone(), &buf);
        let mut persist = Persist::new(&shared);

        let rec = Rec {
            a: 0x0102_0304,
            b: true,
        };
        persist.store_tlv(0x1001, &rec).unwrap();

        // Plain values serialize as the anonymous TLV element
        persist.store_tlv(0x1002, 42u8).unwrap();
        assert_eq!(mem.get(0x1002).as_deref(), Some(&[0x04, 42][..]));

        let raw = load(&shared, 0x1001).unwrap();
        let back = Rec::from_tlv(&TLVElement::new(&raw)).unwrap();
        assert_eq!(back, rec);

        // Overwrite replaces the value
        persist.store_tlv(0x1001, 7u8).unwrap();
        assert_eq!(load(&shared, 0x1001).as_deref(), Some(&[0x04, 7][..]));

        // A value that does not fit the scratch buffer is an error, not a truncation
        let big = [0u8; 100];
        let err = Persist::strict(&shared)
            .store(0x1003, |buf| {
                let mut wb = crate::utils::storage::WriteBuf::new(buf);
                big.to_tlv(&TLVTag::Anonymous, &mut wb)?;
                Ok::<_, PersistError>(Some(wb.get_tail()))
            })
            .unwrap_err();
        assert_eq!(err.code(), PersistErrorCode::BufferTooSmall);
        assert_eq!(mem.get(0x1003), None);
    }

    #[test]
    fn persist_load_tlv_of_an_undecodable_value_is_invalid() {
        let mut mem = MemKvBlobStore::default();
        let buf = Mutex::new(RefCell::new([0u8; 32]));

        // A `u8` stored where a `bool` is loaded
        mem.store(1, &[0x04, 42], &mut []).unwrap();

        let shared = SharedKvBlobStore::new(mem, &buf);

        let err = Persist::strict(&shared).load_tlv::<bool>(1).unwrap_err();
        assert_eq!(err.code(), PersistErrorCode::InvalidValue);

        // ... read as absent unless strict
        assert_eq!(Persist::new(&shared).load_tlv::<bool>(1).unwrap(), None);
    }

    #[test]
    fn persist_remove_then_load_is_none() {
        let mem = MemKvBlobStore::default();
        let buf = Mutex::new(RefCell::new([0u8; 32]));
        let shared = SharedKvBlobStore::new(mem.clone(), &buf);
        let mut persist = Persist::new(&shared);

        persist.store_tlv(3, 1u8).unwrap();
        persist.store_tlv(4, 2u8).unwrap();
        assert!(load(&shared, 3).is_some());

        persist.remove(3).unwrap();
        assert_eq!(load(&shared, 3), None);
        // Other keys are untouched
        assert!(load(&shared, 4).is_some());

        // Removing a missing key is fine
        persist.remove(3).unwrap();
        persist.remove(0xffff).unwrap();

        persist.run().unwrap();
    }

    #[test]
    fn persist_with_dummy_store() {
        let buf = Mutex::new(RefCell::new([0u8; 32]));
        let shared = SharedKvBlobStore::new(DummyKvBlobStore, &buf);
        let mut persist = Persist::new(&shared);

        persist.store_tlv(1, 5u8).unwrap();
        assert_eq!(load(&shared, 1), None);
        persist.remove(1).unwrap();
        persist.run().unwrap();
    }

    #[cfg(feature = "std")]
    mod fileio {
        use super::super::{DirKvBlobStore, FileKvBlobStore, KvBlobStore, PersistErrorCode};

        fn exercise(store: &mut dyn KvBlobStore) {
            let mut buf = [0u8; 64];

            // Missing key
            assert_eq!(store.load(1, &mut buf).unwrap(), None);

            // Store / load
            store.store(1, &[1, 2, 3], &mut buf).unwrap();
            assert_eq!(store.load(1, &mut buf).unwrap(), Some(&[1, 2, 3][..]));

            // Second key, then overwrite the first
            store.store(2, &[9; 40], &mut buf).unwrap();
            store.store(1, &[4, 5], &mut buf).unwrap();
            assert_eq!(store.load(1, &mut buf).unwrap(), Some(&[4, 5][..]));
            assert_eq!(store.load(2, &mut buf).unwrap(), Some(&[9; 40][..]));

            // Empty value is stored as such and distinguishable from a missing key
            store.store(3, &[], &mut buf).unwrap();
            assert_eq!(store.load(3, &mut buf).unwrap(), Some(&[][..]));

            // Buffer too small
            let mut small = [0u8; 10];
            assert_eq!(
                store.load(2, &mut small).unwrap_err().code(),
                PersistErrorCode::BufferTooSmall
            );
            // Remove (twice) then load
            store.remove(1, &mut buf).unwrap();
            store.remove(1, &mut buf).unwrap();
            assert_eq!(store.load(1, &mut buf).unwrap(), None);
            assert_eq!(store.load(2, &mut buf).unwrap(), Some(&[9; 40][..]));
        }

        #[test]
        fn dir_store_roundtrip() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("kv");

            let mut store = DirKvBlobStore::new(path.clone());
            exercise(&mut store);

            // Keys are files named after the key; data survives a fresh instance
            assert!(path.join("k_0002").is_file());
            assert!(!path.join("k_0001").exists());

            let mut reopened = DirKvBlobStore::new(path);
            let reopened: &mut dyn KvBlobStore = &mut reopened;
            let mut buf = [0u8; 64];
            assert_eq!(reopened.load(2, &mut buf).unwrap(), Some(&[9; 40][..]));
            assert_eq!(reopened.load(1, &mut buf).unwrap(), None);
        }

        /// A value that exactly fills the caller's buffer loads fine.
        #[test]
        fn dir_store_exact_fit_buffer() {
            let dir = tempfile::tempdir().unwrap();
            let mut store = DirKvBlobStore::new(dir.path().join("kv"));
            let store: &mut dyn KvBlobStore = &mut store;

            let mut buf = [0u8; 64];
            store.store(2, &[9; 40], &mut buf).unwrap();

            let mut exact = [0u8; 40];
            assert_eq!(store.load(2, &mut exact).unwrap(), Some(&[9; 40][..]));
        }

        #[test]
        fn dir_store_missing_dir_loads_none() {
            let dir = tempfile::tempdir().unwrap();
            let mut store = DirKvBlobStore::new(dir.path().join("does-not-exist"));
            let store: &mut dyn KvBlobStore = &mut store;

            let mut buf = [0u8; 8];
            assert_eq!(store.load(1, &mut buf).unwrap(), None);
            store.remove(1, &mut buf).unwrap();
        }

        #[test]
        fn file_store_roundtrip() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("chip_kvs");

            let mut store = FileKvBlobStore::new(path.clone());
            exercise(&mut store);

            // Everything lives in the single file and survives a fresh instance
            assert!(path.is_file());

            let mut reopened = FileKvBlobStore::new(path);
            let reopened: &mut dyn KvBlobStore = &mut reopened;
            let mut buf = [0u8; 64];
            assert_eq!(reopened.load(2, &mut buf).unwrap(), Some(&[9; 40][..]));
            assert_eq!(reopened.load(3, &mut buf).unwrap(), Some(&[][..]));
            assert_eq!(reopened.load(1, &mut buf).unwrap(), None);
        }

        /// A value that exactly fills the caller's buffer loads fine.
        #[test]
        fn file_store_exact_fit_buffer() {
            let dir = tempfile::tempdir().unwrap();
            let mut store = FileKvBlobStore::new(dir.path().join("chip_kvs"));
            let store: &mut dyn KvBlobStore = &mut store;

            let mut buf = [0u8; 64];
            store.store(2, &[9; 40], &mut buf).unwrap();

            let mut exact = [0u8; 40];
            assert_eq!(store.load(2, &mut exact).unwrap(), Some(&[9; 40][..]));
        }

        #[test]
        fn file_store_missing_file_loads_none() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("absent");
            let mut store = FileKvBlobStore::new(path.clone());
            let store: &mut dyn KvBlobStore = &mut store;

            let mut buf = [0u8; 8];
            assert_eq!(store.load(1, &mut buf).unwrap(), None);
            // A load alone does not create the file
            assert!(!path.exists());

            // A remove of a missing key writes the (empty) file
            store.remove(1, &mut buf).unwrap();
            assert!(path.is_file());
        }
    }
}
