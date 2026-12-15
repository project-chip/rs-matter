/*
 *
 *    Copyright (c) 2022-2026 Project CHIP Authors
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

//! The error type of `rs-matter`.

use core::panic::Location;

#[doc(hidden)]
pub mod __private {
    #[cfg(feature = "defmt")]
    pub use defmt;
}

/// The number of places an error records with the `error-location` feature:
/// where it was created, and the first conversions after that.
///
/// 4 by default. The features `max-error-locations-3`, `max-error-locations-2` and
/// `max-error-locations-1` lower it, to save flash. When several of these features
/// are on, the largest wins.
pub const MAX_ERROR_LOCATIONS: usize = if cfg!(feature = "max-error-locations-4") {
    4
} else if cfg!(feature = "max-error-locations-3") {
    3
} else if cfg!(feature = "max-error-locations-2") {
    2
} else if cfg!(feature = "max-error-locations-1") {
    1
} else {
    4
};

/// Define the error type of a crate: a newtype over [`Error2`] with the given code.
///
/// The type is local to the crate, so the crate can implement `From` for the
/// errors of the crates below it with [`error_from!`](crate::error_from), and `?`
/// converts them. It dereferences to the `Error2` inside, e.g. for its `details`
/// and `backtrace`.
///
/// The code must be local to the crate, and needs `impl From<Code> for ErrorCode`,
/// for the bridge to the legacy `Error`.
#[macro_export]
macro_rules! error_type {
    ($(#[$meta:meta])* $vis:vis $name:ident, $code:ty) => {
        $(#[$meta])*
        $vis struct $name($crate::error::Error2<$code>);

        impl $name {
            $crate::__error_track_caller! {
                /// Create an error with the given code.
                pub fn new(code: $code) -> Self {
                    Self($crate::error::Error2::new(code))
                }
            }

            /// The code of the error.
            pub const fn code(&self) -> $code {
                self.0.code()
            }

            $crate::__error_track_caller! {
                /// Convert into an error with the given code, see `Error2::convert`.
                pub fn convert<U: $crate::error::MatterError>(
                    self,
                    code: U,
                ) -> $crate::error::Error2<U> {
                    self.0.convert(code)
                }
            }

            /// The `Error2` inside.
            pub fn into_inner(self) -> $crate::error::Error2<$code> {
                self.0
            }
        }

        impl core::ops::Deref for $name {
            type Target = $crate::error::Error2<$code>;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl From<$code> for $name {
            $crate::__error_track_caller! {
                fn from(code: $code) -> Self {
                    Self::new(code)
                }
            }
        }

        impl From<$crate::error::Error2<$code>> for $name {
            fn from(err: $crate::error::Error2<$code>) -> Self {
                Self(err)
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::Debug::fmt(&self.0, f)
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::Display::fmt(&self.0, f)
            }
        }

        impl core::error::Error for $name {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
                core::error::Error::source(&self.0)
            }
        }

        $crate::__error_type_defmt!($name);

        // TODO: Remove the two bridges together with the legacy `Error`
        impl From<$name> for $crate::error::Error {
            $crate::__error_track_caller! {
                fn from(err: $name) -> Self {
                    err.0.into()
                }
            }
        }

        impl From<$code> for $crate::error::Error {
            $crate::__error_track_caller! {
                fn from(code: $code) -> Self {
                    $crate::error::Error::new(code.into())
                }
            }
        }
    };
}

/// Implement `From<$from> for $to` for two error types defined with
/// [`error_type!`](crate::error_type), so that `?` converts them.
///
/// The code is converted with `From`, so `impl From<FromCode> for ToCode` is
/// needed. Alternatively, a body given after the types does the conversion. It
/// gets the error as `$err`, and should end with `$err.convert(code).into()`.
///
/// With `alloc` and `backtrace`, the converted error is kept as the source of the
/// new one. With `error-location`, the place of the conversion, e.g. the `?`, is
/// recorded.
#[macro_export]
macro_rules! error_from {
    ($(#[$meta:meta])* $from:ty => $to:ty) => {
        $crate::error_from!($(#[$meta])* $from => $to, |err| {
            let code = err.code().into();
            err.convert(code).into()
        });
    };
    ($(#[$meta:meta])* $from:ty => $to:ty, |$err:ident| $body:expr) => {
        $(#[$meta])*
        impl From<$from> for $to {
            $crate::__error_track_caller! {
                fn from($err: $from) -> Self {
                    $body
                }
            }
        }
    };
}

// Adds `#[track_caller]` to the given function with the `error-location` feature
// of this crate rather than of the crate that expands the macro
#[cfg(feature = "error-location")]
#[doc(hidden)]
#[macro_export]
macro_rules! __error_track_caller {
    ($($item:tt)*) => {
        #[track_caller]
        $($item)*
    };
}

#[cfg(not(feature = "error-location"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __error_track_caller {
    ($($item:tt)*) => {
        $($item)*
    };
}

// Chosen by the `defmt` feature of this crate rather than of the crate that
// expands `error_type!`, like the `defmt::Format` of `Error2`
#[cfg(feature = "defmt")]
#[doc(hidden)]
#[macro_export]
macro_rules! __error_type_defmt {
    ($name:ident) => {
        impl $crate::error::__private::defmt::Format for $name {
            fn format(&self, f: $crate::error::__private::defmt::Formatter<'_>) {
                $crate::error::__private::defmt::Format::format(&self.0, f)
            }
        }
    };
}

#[cfg(not(feature = "defmt"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __error_type_defmt {
    ($name:ident) => {};
}

/// The bounds that every error code type must satisfy in order to be used as the
/// code of an [`Error2`].
///
/// Blanket-implemented, so a crate defining its own error code enum only needs the
/// usual derives - it never implements this trait explicitly.
#[cfg(not(feature = "defmt"))]
pub trait MatterError: Copy + core::fmt::Debug {}

#[cfg(not(feature = "defmt"))]
impl<T> MatterError for T where T: Copy + core::fmt::Debug {}

/// The bounds that every error code type must satisfy in order to be used as the
/// code of an [`Error2`].
///
/// Blanket-implemented, so a crate defining its own error code enum only needs the
/// usual derives - it never implements this trait explicitly.
#[cfg(feature = "defmt")]
pub trait MatterError: Copy + core::fmt::Debug + defmt::Format {}

#[cfg(feature = "defmt")]
impl<T> MatterError for T where T: Copy + core::fmt::Debug + defmt::Format {}

/// Where an error was created, and where it was converted after that.
///
/// Empty, and of size zero, without the `error-location` feature.
#[derive(Clone, Copy)]
struct Locations {
    #[cfg(feature = "error-location")]
    locations: [Option<&'static Location<'static>>; MAX_ERROR_LOCATIONS],
}

#[cfg(feature = "error-location")]
impl Locations {
    /// Only the place of the caller.
    #[track_caller]
    #[inline(always)]
    fn caller() -> Self {
        let mut locations = [None; MAX_ERROR_LOCATIONS];
        locations[0] = Some(Location::caller());

        Self { locations }
    }

    /// These places, followed by the one of the caller if there is room for it.
    #[track_caller]
    #[inline(always)]
    fn with_caller(mut self) -> Self {
        if let Some(slot) = self.locations.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(Location::caller());
        }

        self
    }

    fn iter(&self) -> impl Iterator<Item = &'static Location<'static>> + '_ {
        self.locations.iter().flatten().copied()
    }
}

#[cfg(not(feature = "error-location"))]
impl Locations {
    #[inline(always)]
    const fn caller() -> Self {
        Self {}
    }

    #[inline(always)]
    const fn with_caller(self) -> Self {
        self
    }

    fn iter(&self) -> impl Iterator<Item = &'static Location<'static>> + '_ {
        core::iter::empty()
    }
}

#[cfg(feature = "error-location")]
impl core::fmt::Display for Locations {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (index, location) in self.iter().enumerate() {
            let prefix = if index == 0 { " at " } else { ", via " };
            write!(f, "{prefix}{location}")?;
        }

        Ok(())
    }
}

#[cfg(all(feature = "defmt", feature = "error-location"))]
impl defmt::Format for Locations {
    fn format(&self, f: defmt::Formatter<'_>) {
        for (index, location) in self.iter().enumerate() {
            let prefix = if index == 0 { " at " } else { ", via " };
            defmt::write!(
                f,
                "{=str}{=str}:{=u32}:{=u32}",
                prefix,
                location.file(),
                location.line(),
                location.column()
            );
        }
    }
}

/// Generic error struct holding any Matter error code and backtrace info.
///
/// With the `error-location` feature, it also records where it was created, and
/// where it was converted after that (see [`Error2::locations`]).
pub struct Error2<T> {
    code: T,
    locations: Locations,
    #[cfg(all(feature = "std", feature = "backtrace"))]
    backtrace: std::backtrace::Backtrace,
    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    inner: Option<Box<dyn core::error::Error + Send + Sync>>,
}

impl<T: MatterError> Error2<T> {
    #[cfg_attr(feature = "error-location", track_caller)]
    pub fn new(code: T) -> Self {
        Self::new_at(code, Locations::caller())
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    #[cfg_attr(feature = "error-location", track_caller)]
    pub fn new_with_details(
        code: T,
        detailed_err: Box<dyn core::error::Error + Send + Sync>,
    ) -> Self {
        Self::new_with_details_at(code, detailed_err, Locations::caller())
    }

    /// Create an error with the given code, for an error of another kind, e.g.
    /// a `std::io::Error`.
    ///
    /// With `alloc` and `backtrace`, `source` is kept as the source of the new
    /// error. Otherwise it is dropped.
    #[cfg_attr(feature = "error-location", track_caller)]
    pub fn new_with_source<E>(code: T, source: E) -> Self
    where
        E: core::error::Error + Send + Sync + 'static,
    {
        #[cfg(all(feature = "alloc", feature = "backtrace"))]
        {
            Self::new_with_details(code, Box::new(source))
        }

        #[cfg(not(all(feature = "alloc", feature = "backtrace")))]
        {
            let _ = source;

            Self::new(code)
        }
    }

    fn new_at(code: T, locations: Locations) -> Self {
        Self {
            code,
            locations,
            #[cfg(all(feature = "std", feature = "backtrace"))]
            backtrace: std::backtrace::Backtrace::capture(),
            #[cfg(all(feature = "alloc", feature = "backtrace"))]
            inner: None,
        }
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    fn new_with_details_at(
        code: T,
        detailed_err: Box<dyn core::error::Error + Send + Sync>,
        locations: Locations,
    ) -> Self {
        Self {
            code,
            locations,
            #[cfg(feature = "std")]
            backtrace: std::backtrace::Backtrace::capture(),
            inner: Some(detailed_err),
        }
    }

    pub const fn code(&self) -> T {
        self.code
    }

    /// Where the error was created, followed by the places where it was converted
    /// after that, up to [`MAX_ERROR_LOCATIONS`] in all.
    ///
    /// Empty without the `error-location` feature.
    pub fn locations(&self) -> impl Iterator<Item = &'static Location<'static>> + '_ {
        self.locations.iter()
    }

    #[cfg(all(feature = "std", feature = "backtrace"))]
    pub const fn backtrace(&self) -> &std::backtrace::Backtrace {
        &self.backtrace
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    pub fn details(&self) -> Option<&(dyn core::error::Error + Send + Sync + 'static)> {
        self.inner.as_ref().map(|err| err.as_ref())
    }

    /// Convert into an error with the given code.
    ///
    /// With `alloc` and `backtrace`, the new error captures its own backtrace and
    /// keeps this one as its source, like the bridge to the legacy `Error` does.
    /// Otherwise only the code is kept.
    ///
    /// With `error-location`, the new error has the places of this one, followed
    /// by the place of the conversion.
    #[cfg_attr(feature = "error-location", track_caller)]
    pub fn convert<U: MatterError>(self, code: U) -> Error2<U>
    where
        T: Send + Sync + 'static,
    {
        let locations = self.locations.with_caller();

        #[cfg(all(feature = "alloc", feature = "backtrace"))]
        {
            if self.keep_as_source() {
                return Error2::new_with_details_at(code, Box::new(self), locations);
            }
        }

        Error2::new_at(code, locations)
    }

    /// Whether a conversion into another error keeps this one as its source.
    ///
    /// Not when backtraces are disabled at run time and this error has no source
    /// of its own: it would add only its code, at the cost of an allocation.
    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    fn keep_as_source(&self) -> bool {
        #[cfg(feature = "std")]
        {
            self.inner.is_some()
                || self.backtrace.status() == std::backtrace::BacktraceStatus::Captured
        }

        #[cfg(not(feature = "std"))]
        {
            true
        }
    }
}

impl<T: MatterError> From<T> for Error2<T> {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(value: T) -> Self {
        Error2::new(value)
    }
}

impl<T: MatterError> core::fmt::Debug for Error2<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // TODO: Does this show the error type?
        write!(f, "Error::{:?}", self.code)?;

        #[cfg(feature = "error-location")]
        write!(f, "{}", self.locations)?;

        #[cfg(all(feature = "std", feature = "backtrace"))]
        {
            if self.backtrace.status() == std::backtrace::BacktraceStatus::Captured {
                write!(f, "\n{}", self.backtrace)?;
            }
        }

        #[cfg(all(feature = "alloc", feature = "backtrace"))]
        {
            if let Some(inner) = &self.inner {
                write!(f, "\nCaused by: {:?}", inner)?;
            }
        }

        Ok(())
    }
}

impl<T: MatterError> core::fmt::Display for Error2<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        #[cfg(all(feature = "alloc", feature = "backtrace"))]
        {
            let err_msg = self
                .inner
                .as_ref()
                .map_or(Default::default(), |err| err.to_string());

            if err_msg.is_empty() {
                write!(f, "{:?}", self.code())
            } else {
                write!(f, "{:?}: {}", self.code(), err_msg)
            }
        }
        #[cfg(not(all(feature = "alloc", feature = "backtrace")))]
        {
            write!(f, "{:?}", self.code())
        }
    }
}

#[cfg(feature = "defmt")]
impl<T: MatterError> defmt::Format for Error2<T> {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "{:?}", self.code());

        #[cfg(feature = "error-location")]
        defmt::write!(f, "{}", self.locations);
    }
}

impl<T: MatterError> core::error::Error for Error2<T> {
    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.inner
            .as_ref()
            .map(|e| e.as_ref() as &(dyn core::error::Error + 'static))
    }
}

pub type BufferError = Error2<BufferErrorCode>;

/// The errors raised by the byte buffers in [`crate::storage`] - [`crate::storage::WriteBuf`]
/// and [`crate::storage::ReadBuf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum BufferErrorCode {
    /// A fixed-capacity buffer could not accept the data.
    BufferTooSmall,
    /// A read ran past the end of the input.
    UnexpectedEof,
}

pub type Base38Error = Error2<Base38ErrorCode>;

/// The errors raised by the base38 codec in [`crate::codec::base38`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Base38ErrorCode {
    /// A character outside the base38 alphabet was encountered while decoding.
    InvalidCharacter,
    /// A base38 chunk had a length that cannot encode a whole number of bytes.
    InvalidLength,
    /// The caller-supplied output container could not fit the result.
    OutputTooSmall,
}

// TODO: Remove these bridges once all dependent crates have been refactored to
// explicitly handle `BufferError`.
//
// `Base38Error` needs no bridge: its only consumer (`rs-matter-pairing`) already
// converts it explicitly at the call site.

impl From<BufferErrorCode> for ErrorCode {
    fn from(value: BufferErrorCode) -> Self {
        match value {
            BufferErrorCode::BufferTooSmall => ErrorCode::BufferTooSmall,
            BufferErrorCode::UnexpectedEof => ErrorCode::TruncatedPacket,
        }
    }
}

impl From<BufferErrorCode> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(value: BufferErrorCode) -> Self {
        Error::new(value.into())
    }
}

/// Bridge any `Error2` to the legacy `Error`, given a conversion for its code.
///
/// With `alloc` and `backtrace`, the new error captures its own backtrace and
/// keeps the `Error2` - with its code and backtrace - as its source, unless
/// backtraces are disabled at run time (see `Error2::keep_as_source`).
///
/// With `error-location`, the new error has the places of the `Error2`, followed by
/// the place of the conversion, like `Error2::convert`.
///
/// A crate defining its own error code only needs `impl From<ItsCode> for ErrorCode`,
/// which the orphan rule does allow it - unlike an impl over `Error2<ItsCode>`,
/// where neither type is local to it.
impl<T> From<Error2<T>> for Error
where
    T: MatterError + Into<ErrorCode> + Send + Sync + 'static,
{
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(value: Error2<T>) -> Self {
        let locations = value.locations.with_caller();

        #[cfg(all(feature = "alloc", feature = "backtrace"))]
        {
            if value.keep_as_source() {
                return Self::new_with_details_at(value.code().into(), Box::new(value), locations);
            }
        }

        Self::new_at(value.code().into(), locations)
    }
}

// ---
// TODO: The code below shall be removed after the complete implementation
// of the error refactor is defined by the `docs/error-refactor-issue-192.md` document.

use core::{array::TryFromSliceError, str::Utf8Error};

#[cfg(all(feature = "alloc", feature = "backtrace"))]
use alloc::{boxed::Box, string::ToString};

use crate::io;

// TODO: The error code enum is in a need of an overhaul
//
// We need separate error enums per chunks of functionality
// and a way to map them to concrete IM and SC status codes
//
// This is a non-trivial effort though as we need to also generify
// the returned error type of all APIs that take callbacks that return errors
// (i.e., `Exchange::with_*`, `WriteBuf::append_with_buf` etc.)
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ErrorCode {
    // The codes that `TlvErrorCode` maps to come first and in its order, and
    // each TLV code has the value of its legacy code, so that
    // `From<TlvErrorCode> for Error` compiles to nothing.
    //
    // They start at 2 because the TLV codes must not have the values of the
    // IM statuses `Success` (0) and `Failure` (1): an error
    // code can hold both the TLV codes and the IM status codes, e.g. the
    // error of `rs-matter-dm-core`. See "Code values" in
    // `docs/error-refactor-issue-192.md`.
    InvalidData = 2,
    TLVTypeMismatch,
    NotFound,
    Invalid,
    ConstraintError,
    /// `TlvErrorCode::UnexpectedNull`; reported as a constraint error
    TLVUnexpectedNull,
    // TODO: Rename to `TLVNoWriteSpace` or similar, so that it is clear
    // that this error code should _only_ be used when writing a TLV using
    // a `TLVWrite` instance which happens to run out of space
    //
    // All other cases of running out of space should use the generic:
    // - `ResourceExhausted` (when number of fabrics, ACLs, sessions or exchanges becomes too big)
    // - `BufferTooSmall` or `ConstraintError` when other internal buffers don't fit the data
    // - ... or use-case-specific error codes like `NoSpaceExchanges` and `NoSpaceSessions`.
    NoSpace,
    AlreadyExists,
    AttributeNotFound,
    AttributeIsCustom,
    BufferTooSmall,
    ClusterNotFound,
    CommandNotFound,
    Duplicate,
    NodeNotFound,
    EndpointNotFound,
    EventNotFound,
    InvalidAction,
    InvalidCommand,
    FailSafeRequired,
    NeedsTimedInteraction,
    DynamicConstraintError,
    InvalidDataType,
    UnsupportedAccess,
    ResourceExhausted,
    Busy,
    DataVersionMismatch,
    BtpError,
    MdnsError,
    NoCommand,
    NoEndpoint,
    NoExchange,
    NoFabricId,
    NoHandler,
    NoNetworkInterface,
    DBusError,
    NoNodeId,
    NoMemory,
    NoSession,
    /// The CASE responder has no fabric and node ID matching our Sigma1, e.g. because it is
    /// no longer on our fabric, or because it is not the node we asked for.
    NoSharedTrustRoots,
    NoSpaceExchanges,
    NoSpaceSessions,
    TxTimeout,
    RxTimeout,
    NoTagFound,
    PacketPoolExhaust,
    StdIoError,
    SysTimeFail,
    InvalidAAD,
    /// An element was received on a transport that cannot carry it - a command
    /// with the `L` (Large Message) quality over a transport that is not
    /// large-message capable. Maps to `ImStatusErrorCode::InvalidTransportType`.
    InvalidTransportType,
    InvalidKeyLength,
    InvalidOpcode,
    InvalidProto,
    InvalidPeerAddr,
    // Invalid Auth Key in the Matter Certificate
    InvalidAuthKey,
    InvalidSignature,
    InvalidState,
    /// The request was well-formed but cannot be carried out in the state
    /// the resource is in - a fan asked for a speed it cannot switch to right
    /// now, say. Maps to `ImStatusErrorCode::InvalidInState`, unlike the internal
    /// `InvalidState`, which is reported as a generic failure.
    InvalidInState,
    InvalidTime,
    InvalidArgument,
    RwLock,
    TLVNotFound,
    TruncatedPacket,
    Utf8Fail,
    GennCommInvalidAuthentication,
    NocInvalidNoc,
    NocInvalidPublicKey,
    NocMissingCsr,
    NocFabricTableFull,
    NocFabricConflict,
    NocLabelConflict,
    NocInvalidFabricIndex,
    NocInvalidAdminSubject,
    /// The operation was cancelled by its caller.
    Cancelled,
    Failure,
    // Certification Declaration errors
    CdInvalidFormat,
    CdInvalidSignature,
    CdSigningKeyNotFound,
    CdInvalidVendorId,
    CdInvalidProductId,
    CdInvalidPaa,
}

impl From<ErrorCode> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

pub struct Error {
    code: ErrorCode,
    locations: Locations,
    #[cfg(all(feature = "std", feature = "backtrace"))]
    backtrace: std::backtrace::Backtrace,
    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    inner: Option<Box<dyn core::error::Error + Send + Sync>>,
}

impl Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    pub fn new(code: ErrorCode) -> Self {
        Self::new_at(code, Locations::caller())
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    #[cfg_attr(feature = "error-location", track_caller)]
    pub fn new_with_details(
        code: ErrorCode,
        detailed_err: Box<dyn core::error::Error + Send + Sync>,
    ) -> Self {
        Self::new_with_details_at(code, detailed_err, Locations::caller())
    }

    fn new_at(code: ErrorCode, locations: Locations) -> Self {
        Self {
            code,
            locations,
            #[cfg(all(feature = "std", feature = "backtrace"))]
            backtrace: std::backtrace::Backtrace::capture(),
            #[cfg(all(feature = "alloc", feature = "backtrace"))]
            inner: None,
        }
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    fn new_with_details_at(
        code: ErrorCode,
        detailed_err: Box<dyn core::error::Error + Send + Sync>,
        locations: Locations,
    ) -> Self {
        Self {
            code,
            locations,
            #[cfg(feature = "std")]
            backtrace: std::backtrace::Backtrace::capture(),
            inner: Some(detailed_err),
        }
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Where the error was created, followed by the places where it was converted
    /// after that, up to [`MAX_ERROR_LOCATIONS`] in all.
    ///
    /// Empty without the `error-location` feature.
    pub fn locations(&self) -> impl Iterator<Item = &'static Location<'static>> + '_ {
        self.locations.iter()
    }

    /// Whether this error means the peer never answered.
    pub const fn is_peer_unresponsive(&self) -> bool {
        matches!(self.code, ErrorCode::TxTimeout | ErrorCode::RxTimeout)
    }

    #[cfg(all(feature = "std", feature = "backtrace"))]
    pub const fn backtrace(&self) -> &std::backtrace::Backtrace {
        &self.backtrace
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    pub fn details(&self) -> Option<&(dyn core::error::Error + Send + Sync + 'static)> {
        self.inner.as_ref().map(|err| err.as_ref())
    }

    /// Convert into an [`Error2`] with the given code.
    ///
    /// This is for the bridges from the legacy `Error` into the error of a crate
    /// that has been converted. It works like [`Error2::convert`]: with `alloc`
    /// and `backtrace`, the new error captures its own backtrace and keeps this
    /// one as its source. Otherwise only the code is kept.
    ///
    /// With `error-location`, the new error has the places of this one, followed
    /// by the place of the conversion.
    #[cfg_attr(feature = "error-location", track_caller)]
    pub fn convert<U: MatterError>(self, code: U) -> Error2<U> {
        let locations = self.locations.with_caller();

        #[cfg(all(feature = "alloc", feature = "backtrace"))]
        {
            if self.keep_as_source() {
                return Error2::new_with_details_at(code, Box::new(self), locations);
            }
        }

        Error2::new_at(code, locations)
    }

    /// Whether a conversion into another error keeps this one as its source.
    ///
    /// Not when backtraces are disabled at run time and this error has no source
    /// of its own: it would add only its code, at the cost of an allocation.
    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    fn keep_as_source(&self) -> bool {
        #[cfg(feature = "std")]
        {
            self.inner.is_some()
                || self.backtrace.status() == std::backtrace::BacktraceStatus::Captured
        }

        #[cfg(not(feature = "std"))]
        {
            true
        }
    }
}

#[cfg(all(feature = "std", feature = "backtrace"))]
impl From<std::io::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: std::io::Error) -> Self {
        Self::new_with_details(ErrorCode::StdIoError, Box::new(e))
    }
}

#[cfg(all(feature = "std", not(feature = "backtrace")))]
impl From<std::io::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(_e: std::io::Error) -> Self {
        Self::new(ErrorCode::StdIoError)
    }
}

#[cfg(feature = "std")]
impl<T> From<std::sync::PoisonError<T>> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(_e: std::sync::PoisonError<T>) -> Self {
        Self::new(ErrorCode::RwLock)
    }
}

#[cfg(all(target_os = "linux", feature = "bluer", not(feature = "backtrace")))]
impl From<bluer::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: bluer::Error) -> Self {
        // Log the error given that we lose all context from the
        // original error here
        error!("Error in BTP: {}", display2format!(e));
        Self::new(ErrorCode::BtpError)
    }
}

#[cfg(all(target_os = "linux", feature = "bluer", feature = "backtrace"))]
impl From<bluer::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: bluer::Error) -> Self {
        Self::new_with_details(ErrorCode::BtpError, Box::new(e))
    }
}

#[cfg(all(feature = "zbus", not(feature = "backtrace")))]
impl From<zbus::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: zbus::Error) -> Self {
        // Log the error given that we lose all context from the
        // original error here
        error!("Error in D-Bus: {}", display2format!(e));
        Self::new(ErrorCode::DBusError)
    }
}

#[cfg(all(feature = "zbus", feature = "backtrace"))]
impl From<zbus::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: zbus::Error) -> Self {
        Self::new_with_details(ErrorCode::DBusError, Box::new(e))
    }
}

#[cfg(all(feature = "zbus", not(feature = "backtrace")))]
impl From<zbus::zvariant::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: zbus::zvariant::Error) -> Self {
        // Log the error given that we lose all context from the
        // original error here
        error!("Error in D-Bus: {}", display2format!(e));
        Self::new(ErrorCode::DBusError)
    }
}

#[cfg(all(feature = "zbus", feature = "backtrace"))]
impl From<zbus::zvariant::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: zbus::zvariant::Error) -> Self {
        Self::new_with_details(ErrorCode::DBusError, Box::new(e))
    }
}

#[cfg(all(feature = "zbus", not(feature = "backtrace")))]
impl From<zbus::fdo::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: zbus::fdo::Error) -> Self {
        // Log the error given that we lose all context from the
        // original error here
        error!("Error in D-Bus: {}", display2format!(e));
        Self::new(ErrorCode::DBusError)
    }
}

#[cfg(all(feature = "zbus", feature = "backtrace"))]
impl From<zbus::fdo::Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(e: zbus::fdo::Error) -> Self {
        Self::new_with_details(ErrorCode::DBusError, Box::new(e))
    }
}

#[cfg(feature = "std")]
impl From<std::time::SystemTimeError> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(_e: std::time::SystemTimeError) -> Self {
        Error::new(ErrorCode::SysTimeFail)
    }
}

impl From<TryFromSliceError> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(_e: TryFromSliceError) -> Self {
        Self::new(ErrorCode::Invalid)
    }
}

impl From<Utf8Error> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(_e: Utf8Error) -> Self {
        Self::new(ErrorCode::Utf8Fail)
    }
}

impl<T: num_enum::TryFromPrimitive> From<num_enum::TryFromPrimitiveError<T>> for Error {
    #[cfg_attr(feature = "error-location", track_caller)]
    fn from(_e: num_enum::TryFromPrimitiveError<T>) -> Self {
        Self::new(ErrorCode::Invalid)
    }
}

impl core::fmt::Debug for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Error::{:?}", self.code)?;

        #[cfg(feature = "error-location")]
        write!(f, "{}", self.locations)?;

        #[cfg(all(feature = "std", feature = "backtrace"))]
        {
            if self.backtrace.status() == std::backtrace::BacktraceStatus::Captured {
                write!(f, "\n{}", self.backtrace)?;
            }
        }

        #[cfg(all(feature = "alloc", feature = "backtrace"))]
        {
            if let Some(inner) = &self.inner {
                write!(f, "\nCaused by: {:?}", inner)?;
            }
        }

        Ok(())
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        #[cfg(all(feature = "alloc", feature = "backtrace"))]
        {
            let err_msg = self
                .inner
                .as_ref()
                .map_or(Default::default(), |err| err.to_string());

            if err_msg.is_empty() {
                write!(f, "{:?}", self.code())
            } else {
                write!(f, "{:?}: {}", self.code(), err_msg)
            }
        }
        #[cfg(not(all(feature = "alloc", feature = "backtrace")))]
        {
            write!(f, "{:?}", self.code())
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for Error {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "{:?}", self.code());

        #[cfg(feature = "error-location")]
        defmt::write!(f, "{}", self.locations);
    }
}

impl core::error::Error for Error {
    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.inner
            .as_ref()
            .map(|e| e.as_ref() as &(dyn core::error::Error + 'static))
    }
}

impl io::Error for Error {
    fn kind(&self) -> io::ErrorKind {
        io::ErrorKind::Other
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use core::str::from_utf8;

    use super::{Error, ErrorCode};

    /// A representative slice of the error codes, covering the first and last
    /// variants and the ones with special `From` mappings.
    const CODES: &[ErrorCode] = &[
        ErrorCode::AlreadyExists,
        ErrorCode::AttributeNotFound,
        ErrorCode::BufferTooSmall,
        ErrorCode::ConstraintError,
        ErrorCode::Invalid,
        ErrorCode::InvalidData,
        ErrorCode::InvalidTransportType,
        ErrorCode::NoSpace,
        ErrorCode::TxTimeout,
        ErrorCode::RxTimeout,
        ErrorCode::StdIoError,
        ErrorCode::SysTimeFail,
        ErrorCode::RwLock,
        ErrorCode::Utf8Fail,
        ErrorCode::Failure,
        ErrorCode::CdInvalidPaa,
    ];

    #[test]
    fn code_roundtrips_through_error() {
        for code in CODES {
            let err = Error::new(*code);
            assert_eq!(err.code(), *code);

            let err: Error = (*code).into();
            assert_eq!(err.code(), *code);

            // `?` on an `ErrorCode` works via the same `From`
            let res: Result<(), Error> = (|| {
                Err(*code)?;
                Ok(())
            })();
            assert_eq!(res.unwrap_err().code(), *code);
        }
    }

    #[test]
    fn error_code_equality_and_hash() {
        use std::collections::HashSet;

        assert_eq!(ErrorCode::NoSpace, ErrorCode::NoSpace);
        assert_ne!(ErrorCode::NoSpace, ErrorCode::NoSpaceExchanges);

        let set: HashSet<ErrorCode> = CODES.iter().copied().collect();
        assert_eq!(set.len(), CODES.len());

        // Copy semantics
        let a = ErrorCode::Busy;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn display_and_debug_do_not_panic() {
        for code in CODES {
            let err = Error::new(*code);

            let display = format!("{err}");
            let debug = format!("{err:?}");
            let code_debug = format!("{code:?}");

            // Display is the code's Debug name; Debug wraps it as `Error::<name>`
            assert!(
                display.starts_with(&code_debug),
                "{display} vs {code_debug}"
            );
            assert!(
                debug.starts_with(&format!("Error::{code_debug}")),
                "{debug}"
            );
        }
    }

    #[test]
    fn is_peer_unresponsive_only_for_timeouts() {
        assert!(Error::new(ErrorCode::TxTimeout).is_peer_unresponsive());
        assert!(Error::new(ErrorCode::RxTimeout).is_peer_unresponsive());

        for code in CODES {
            if !matches!(code, ErrorCode::TxTimeout | ErrorCode::RxTimeout) {
                assert!(!Error::new(*code).is_peer_unresponsive(), "{code:?}");
            }
        }
    }

    #[test]
    fn core_conversions() {
        let slice_err = <[u8; 4]>::try_from(&[1u8, 2, 3][..]).unwrap_err();
        assert_eq!(Error::from(slice_err).code(), ErrorCode::Invalid);

        // Built at runtime so the lint does not flag a constant-invalid literal
        let invalid: Vec<u8> = (0..2).map(|i| 0xff - i as u8).collect();
        let utf8_err = from_utf8(&invalid).unwrap_err();
        assert_eq!(Error::from(utf8_err).code(), ErrorCode::Utf8Fail);

        #[derive(Debug, Copy, Clone, num_enum::TryFromPrimitive)]
        #[repr(u8)]
        enum Small {
            _One = 1,
        }
        let prim_err = Small::try_from(9u8).unwrap_err();
        assert_eq!(Error::from(prim_err).code(), ErrorCode::Invalid);
    }

    #[test]
    fn error_is_a_core_error() {
        let err = Error::new(ErrorCode::Busy);
        let dyn_err: &dyn core::error::Error = &err;

        // Without details attached there is no source
        assert!(dyn_err.source().is_none());

        // `?` from an `Error` into a boxed error works
        let boxed: Box<dyn core::error::Error + Send + Sync> = Box::new(err);
        assert!(boxed.to_string().contains("Busy"));
    }

    #[test]
    fn embedded_io_error_kind_is_other() {
        use embedded_io_async::{Error as _, ErrorKind};

        assert_eq!(Error::new(ErrorCode::NoSpace).kind(), ErrorKind::Other);
    }

    #[cfg(feature = "std")]
    #[test]
    fn std_conversions() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let err = Error::from(io);
        assert_eq!(err.code(), ErrorCode::StdIoError);

        let lock = std::sync::Mutex::new(());
        let poisoned = std::sync::PoisonError::new(lock.lock().unwrap());
        assert_eq!(Error::from(poisoned).code(), ErrorCode::RwLock);

        let time_err = std::time::UNIX_EPOCH
            .duration_since(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(Error::from(time_err).code(), ErrorCode::SysTimeFail);
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    #[test]
    fn details_are_kept_and_displayed() {
        let err = Error::new(ErrorCode::Busy);
        assert!(err.details().is_none());
        assert_eq!(format!("{err}"), "Busy");

        let inner = std::io::Error::other("disk on fire");
        let err = Error::new_with_details(ErrorCode::StdIoError, Box::new(inner));
        assert_eq!(err.code(), ErrorCode::StdIoError);
        assert!(err.details().unwrap().to_string().contains("disk on fire"));
        assert_eq!(format!("{err}"), "StdIoError: disk on fire");

        // The details are exposed as the `source`
        let dyn_err: &dyn core::error::Error = &err;
        assert!(dyn_err
            .source()
            .unwrap()
            .to_string()
            .contains("disk on fire"));

        // `From<std::io::Error>` also attaches the details under `backtrace`
        #[cfg(feature = "std")]
        {
            let io = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
            let err = Error::from(io);
            assert!(err.details().unwrap().to_string().contains("gone"));
        }
    }

    #[cfg(all(feature = "std", feature = "backtrace"))]
    #[test]
    fn backtrace_capture_does_not_panic() {
        let err = Error::new(ErrorCode::Failure);

        // Capture may be disabled by the environment; only its presence is checked
        let _ = err.backtrace().status();
        let _ = format!("{}", err.backtrace());

        // Debug shows the code (and the places with `error-location`), then the
        // backtrace if one was captured
        let debug = format!("{err:?}");
        assert!(debug.starts_with("Error::Failure"));
        if err.backtrace().status() != std::backtrace::BacktraceStatus::Captured {
            assert!(!debug.contains('\n'), "{debug}");
        }
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    #[test]
    fn converted_error_is_kept_as_source() {
        use super::{BufferError, BufferErrorCode};

        // An error with a source of its own is always kept
        let err = Error::from(BufferError::new_with_details(
            BufferErrorCode::UnexpectedEof,
            Box::new(std::io::Error::other("short read")),
        ));
        assert_eq!(err.code(), ErrorCode::TruncatedPacket);

        let source = core::error::Error::source(&err).unwrap();
        let source = source.downcast_ref::<BufferError>().unwrap();
        assert_eq!(source.code(), BufferErrorCode::UnexpectedEof);

        assert_eq!(
            format!("{err}"),
            "TruncatedPacket: UnexpectedEof: short read"
        );

        let debug = format!("{err:?}");
        assert!(debug.starts_with("Error::TruncatedPacket"));
        assert!(debug.contains("\nCaused by: Error::UnexpectedEof"));
        assert!(debug.contains("short read"));

        // Otherwise only when backtraces are enabled at run time
        #[cfg(feature = "std")]
        {
            let source = BufferError::new(BufferErrorCode::UnexpectedEof);
            let captured = source.backtrace().status() == std::backtrace::BacktraceStatus::Captured;

            assert_eq!(Error::from(source).details().is_some(), captured);
        }
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    #[test]
    fn details_can_be_downcast() {
        use super::{BufferError, BufferErrorCode};

        let err = Error::from(BufferError::new_with_details(
            BufferErrorCode::UnexpectedEof,
            Box::new(std::io::Error::other("short read")),
        ));

        // `Error::details` is the converted `Error2`, and its `details` the I/O error
        let source = err.details().unwrap().downcast_ref::<BufferError>();
        let source = source.unwrap();
        assert_eq!(source.code(), BufferErrorCode::UnexpectedEof);

        let io = source.details().unwrap().downcast_ref::<std::io::Error>();
        assert_eq!(io.unwrap().to_string(), "short read");
    }

    mod newtype {
        use super::super::ErrorCode;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[cfg_attr(feature = "defmt", derive(defmt::Format))]
        pub enum TestErrorCode {
            Busy,
            Other,
        }

        impl From<TestErrorCode> for ErrorCode {
            fn from(value: TestErrorCode) -> Self {
                match value {
                    TestErrorCode::Busy => ErrorCode::Busy,
                    TestErrorCode::Other => ErrorCode::Failure,
                }
            }
        }

        crate::error_type!(pub TestError, TestErrorCode);

        // How a crate converts the error of a crate below it
        impl From<super::super::BufferError> for TestError {
            fn from(err: super::super::BufferError) -> Self {
                err.convert(TestErrorCode::Other).into()
            }
        }
    }

    #[test]
    fn error_type_defines_a_newtype() {
        use super::{Base38ErrorCode, BufferError, BufferErrorCode};
        use newtype::{TestError, TestErrorCode};

        let err = TestError::new(TestErrorCode::Busy);
        assert_eq!(err.code(), TestErrorCode::Busy);
        assert_eq!(format!("{err}"), "Busy");
        assert!(format!("{err:?}").starts_with("Error::Busy"));

        // `?` from its code and from the other error
        let res: Result<(), TestError> = (|| {
            Err(TestErrorCode::Other)?;
            Ok(())
        })();
        assert_eq!(res.unwrap_err().code(), TestErrorCode::Other);

        let res: Result<(), TestError> = (|| {
            Err(BufferError::new(BufferErrorCode::BufferTooSmall))?;
            Ok(())
        })();
        assert_eq!(res.unwrap_err().code(), TestErrorCode::Other);

        // The bridge to the legacy `Error`
        assert_eq!(
            Error::from(TestError::new(TestErrorCode::Busy)).code(),
            ErrorCode::Busy
        );

        let err = err.convert(Base38ErrorCode::OutputTooSmall);
        assert_eq!(err.code(), Base38ErrorCode::OutputTooSmall);
    }

    #[test]
    fn convert_sets_the_code() {
        use super::{Base38ErrorCode, BufferError, BufferErrorCode};

        let err = BufferError::new(BufferErrorCode::BufferTooSmall)
            .convert(Base38ErrorCode::OutputTooSmall);
        assert_eq!(err.code(), Base38ErrorCode::OutputTooSmall);
    }

    #[cfg(all(feature = "alloc", feature = "backtrace"))]
    #[test]
    fn converted_error2_is_kept_as_source() {
        use super::{Base38Error, Base38ErrorCode, BufferError, BufferErrorCode};

        // An error with a source of its own is always kept
        let err = BufferError::new_with_details(
            BufferErrorCode::BufferTooSmall,
            Box::new(std::io::Error::other("full")),
        )
        .convert(Base38ErrorCode::OutputTooSmall);

        let source = err.details().unwrap().downcast_ref::<BufferError>();
        assert_eq!(source.unwrap().code(), BufferErrorCode::BufferTooSmall);
        assert_eq!(format!("{err}"), "OutputTooSmall: BufferTooSmall: full");
        assert!(format!("{err:?}").contains("\nCaused by: Error::BufferTooSmall"));

        // Otherwise only when backtraces are enabled at run time
        #[cfg(feature = "std")]
        {
            let source = BufferError::new(BufferErrorCode::BufferTooSmall);
            let captured = source.backtrace().status() == std::backtrace::BacktraceStatus::Captured;

            let err: Base38Error = source.convert(Base38ErrorCode::OutputTooSmall);
            assert_eq!(err.details().is_some(), captured);
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LowCode {
        Low,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum HighCode {
        High,
    }

    impl From<LowCode> for ErrorCode {
        fn from(_: LowCode) -> Self {
            ErrorCode::InvalidData
        }
    }

    impl From<HighCode> for ErrorCode {
        fn from(_: HighCode) -> Self {
            ErrorCode::Failure
        }
    }

    impl From<LowCode> for HighCode {
        fn from(_: LowCode) -> Self {
            HighCode::High
        }
    }

    crate::error_type!(LowError, LowCode);
    crate::error_type!(HighError, HighCode);
    crate::error_from!(LowError => HighError);

    // Each function records the line of its `?` before running it

    fn low(lines: &mut Vec<u32>) -> Result<(), LowError> {
        lines.push(line!() + 1);
        Err(LowCode::Low)?;
        Ok(())
    }

    fn high(lines: &mut Vec<u32>) -> Result<(), HighError> {
        lines.push(line!() + 1);
        low(lines)?;
        Ok(())
    }

    fn legacy(lines: &mut Vec<u32>) -> Result<(), Error> {
        lines.push(line!() + 1);
        high(lines)?;
        Ok(())
    }

    #[test]
    fn crate_errors_convert() {
        let mut lines = Vec::new();

        let err = high(&mut lines).unwrap_err();
        assert_eq!(err.code(), HighCode::High);
        assert_eq!(legacy(&mut lines).unwrap_err().code(), ErrorCode::Failure);

        let err = LowError::from(err.convert(LowCode::Low));
        assert_eq!(err.into_inner().code(), LowCode::Low);
        assert_eq!(
            HighError::new(HighCode::High).into_inner().code(),
            HighCode::High
        );
    }

    #[cfg(feature = "error-location")]
    #[test]
    fn locations_are_recorded() {
        let mut lines = Vec::new();
        let err = match legacy(&mut lines) {
            Err(err) => err,
            Ok(()) => unreachable!(),
        };

        // Where the error was created, then each conversion, up to the limit
        let expected: Vec<_> = lines
            .into_iter()
            .rev()
            .take(super::MAX_ERROR_LOCATIONS)
            .collect();
        let found: Vec<_> = err.locations().map(|location| location.line()).collect();
        assert_eq!(found, expected);
        assert!(err.locations().all(|location| location.file() == file!()));

        // Debug prints them in the same order
        let mut places = String::new();
        for (index, location) in err.locations().enumerate() {
            let separator = if index == 0 { " at" } else { ", via" };
            places.push_str(&format!("{separator} {location}"));
        }
        let debug = format!("{err:?}");
        assert!(
            debug.starts_with(&format!("Error::Failure{places}")),
            "{debug}"
        );

        // `.into()` records the line that calls it
        let line = line!() + 1;
        let err: Error = ErrorCode::Busy.into();
        assert_eq!(err.locations().next().unwrap().line(), line);

        // Only the first places are kept
        let mut err = LowError::new(LowCode::Low).into_inner();
        for _ in 0..2 * super::MAX_ERROR_LOCATIONS {
            err = err.convert(LowCode::Low);
        }
        assert_eq!(err.locations().count(), super::MAX_ERROR_LOCATIONS);
    }

    /// Converting a legacy `Error` into an `Error2` keeps where the legacy error
    /// was created, and adds the place of the conversion.
    #[cfg(feature = "error-location")]
    #[test]
    fn legacy_convert_keeps_locations() {
        let created = line!() + 1;
        let err = Error::new(ErrorCode::Busy);
        let converted = line!() + 1;
        let err = err.convert(LowCode::Low);

        let expected: Vec<_> = [created, converted]
            .into_iter()
            .take(super::MAX_ERROR_LOCATIONS)
            .collect();
        let found: Vec<_> = err.locations().map(|location| location.line()).collect();
        assert_eq!(found, expected);
    }

    #[cfg(not(feature = "error-location"))]
    #[test]
    fn no_locations_without_the_feature() {
        let err = Error::new(ErrorCode::Busy);
        assert_eq!(err.locations().count(), 0);
        assert_eq!(format!("{err:?}").lines().next(), Some("Error::Busy"));

        #[cfg(not(feature = "backtrace"))]
        assert_eq!(
            core::mem::size_of::<super::Error2<LowCode>>(),
            core::mem::size_of::<LowCode>()
        );
    }
}
