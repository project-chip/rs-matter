/*
 *
 *    Copyright (c) 2027 Project CHIP Authors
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

//! The error of the network side of the transport.

// Only for the bridge to the legacy `Error` below
use crate::utils::error::ErrorCode;

use crate::crypto::{CryptoError, CryptoErrorCode};
use crate::dm::{RunError, RunErrorCode};
use crate::utils::error::{BufferError, BufferErrorCode};

rs_matter_utils::error_type!(
    /// The error of the networks - UDP, TCP, BTP and PAFTP - and of mDNS.
    ///
    /// It never reaches an exchange. When a packet cannot be sent, the transport
    /// logs the error, and the exchange only sees that the peer does not answer
    /// (see [`TransportError`](crate::TransportError)).
    pub NetworkError, NetworkErrorCode
);

/// The errors raised by the networks and by mDNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NetworkErrorCode {
    /// No network interface or Bluetooth adapter can do it, e.g. the address is
    /// of a kind that the network does not serve.
    NoNetworkInterface,
    /// The Bluetooth or Wi-Fi PAF scan found no such device, or the device is not a
    /// commissionable Matter device, or does not answer over Wi-Fi PAF.
    NotFound,
    /// What the peer sent is malformed, or breaks the protocol.
    InvalidData,
    /// There is no room for another connection, packet or mDNS service.
    ResourceExhausted,
    /// The packet does not fit in the buffer, or is larger than the network takes.
    BufferTooSmall,
    /// The platform reported an error: the operating system, the network or
    /// Bluetooth stack, the mDNS daemon or the random number generator.
    Platform,
}

// A node cannot go on without its network, so that `Matter::run` can be awaited together with
// the other jobs of the node. With `alloc` and `backtrace`, the error is kept as the source.
rs_matter_utils::error_from!(NetworkError => RunError, |err| err.convert(RunErrorCode::Failed).into());

// TODO: Remove this bridge once all dependent crates have been refactored to
// explicitly handle `NetworkError`.
impl From<NetworkErrorCode> for ErrorCode {
    fn from(value: NetworkErrorCode) -> Self {
        match value {
            NetworkErrorCode::NoNetworkInterface => ErrorCode::NoNetworkInterface,
            NetworkErrorCode::NotFound => ErrorCode::NotFound,
            NetworkErrorCode::InvalidData => ErrorCode::InvalidData,
            NetworkErrorCode::ResourceExhausted => ErrorCode::ResourceExhausted,
            NetworkErrorCode::BufferTooSmall => ErrorCode::BufferTooSmall,
            NetworkErrorCode::Platform => ErrorCode::StdIoError,
        }
    }
}

impl From<BufferError> for NetworkError {
    rs_matter_utils::__error_track_caller! {
        fn from(err: BufferError) -> Self {
            let code = match err.code() {
                BufferErrorCode::BufferTooSmall => NetworkErrorCode::BufferTooSmall,
                BufferErrorCode::UnexpectedEof => NetworkErrorCode::InvalidData,
            };

            err.convert(code).into()
        }
    }
}

// The networks only need random numbers.
rs_matter_utils::error_from!(CryptoError => NetworkError, |err| {
    let code = match err.code() {
        CryptoErrorCode::NoMemory => NetworkErrorCode::ResourceExhausted,
        CryptoErrorCode::InvalidInput | CryptoErrorCode::BufferTooSmall => {
            NetworkErrorCode::Platform
        }
    };

    err.convert(code).into()
});

/// Convert errors of the platform. With `alloc` and `backtrace`, the error is kept
/// as the source, which has the details.
#[allow(unused_macros)]
macro_rules! platform_error_from {
    ($($err:ty),+ $(,)?) => {
        $(
            impl From<$err> for NetworkError {
                rs_matter_utils::__error_track_caller! {
                    fn from(err: $err) -> Self {
                        crate::utils::error::Error2::new_with_source(
                            NetworkErrorCode::Platform,
                            err,
                        )
                        .into()
                    }
                }
            }
        )+
    };
}

#[cfg(feature = "std")]
platform_error_from!(std::io::Error);

#[cfg(feature = "zbus")]
platform_error_from!(zbus::Error, zbus::zvariant::Error, zbus::fdo::Error);

#[cfg(all(target_os = "linux", feature = "bluer"))]
platform_error_from!(bluer::Error);

#[cfg(feature = "zeroconf")]
platform_error_from!(zeroconf::error::Error);
