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

//! The error type of `rs-matter-pairing`.

rs_matter_utils::error_type!(
    /// The error of `rs-matter-pairing`.
    pub PairingError, PairingErrorCode
);

/// The errors raised when building or parsing onboarding payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PairingErrorCode {
    /// Not a valid onboarding payload, manual pairing code or verifier: a wrong
    /// prefix, character, length or check digit, or a field out of range. Also a
    /// payload too long for an NDEF short record.
    InvalidInput,
    /// A buffer supplied by the caller is too small for the result.
    BufferTooSmall,
}
