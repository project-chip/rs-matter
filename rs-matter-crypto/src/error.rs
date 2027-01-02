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

//! The error type of `rs-matter-crypto`.

rs_matter_utils::error_type!(
    /// The error of `rs-matter-crypto`.
    pub CryptoError, CryptoErrorCode
);

/// The errors raised by the cryptographic operations.
///
/// The codes say what happened, not who caused it: only the caller knows whether
/// an input came from the peer, from storage or from its own code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CryptoErrorCode {
    /// An input cannot be used: wrong length, not a valid key, point, scalar or
    /// signature, a message that fails authenticated decryption, or a point at
    /// infinity to be written, which has no canonical form.
    InvalidInput,
    /// The backend could not allocate memory.
    NoMemory,
    /// A buffer supplied by the caller is too small for the result.
    BufferTooSmall,
}
