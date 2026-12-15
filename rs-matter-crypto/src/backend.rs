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

//! Cryptographic backends.

pub mod dummy;
#[cfg(feature = "mbedtls")]
pub mod mbedtls;
#[cfg(feature = "openssl")]
pub mod openssl;
#[cfg(feature = "rustcrypto")]
pub mod rustcrypto;

#[cfg(any(feature = "rustcrypto", feature = "openssl", feature = "mbedtls"))]
mod ccm {
    use crate::error::{CryptoError, CryptoErrorCode};

    /// The longest message AES-CCM takes with a nonce of `nonce_len` bytes: CCM encodes
    /// the message length in the other `15 - nonce_len` bytes of a block. For the 13-byte
    /// nonce of Matter, 65535 bytes.
    const fn max_msg_len(nonce_len: usize) -> usize {
        let len_bytes = 15usize.saturating_sub(nonce_len);

        if len_bytes >= core::mem::size_of::<usize>() {
            usize::MAX
        } else {
            (1 << (8 * len_bytes)) - 1
        }
    }

    /// Check an AES-CCM encryption in place of a message of `data_len` bytes in a buffer
    /// of `buf_len` bytes, which must also hold the tag.
    pub(crate) fn check_encrypt_len(
        buf_len: usize,
        data_len: usize,
        nonce_len: usize,
        tag_len: usize,
    ) -> Result<(), CryptoError> {
        if data_len
            .checked_add(tag_len)
            .is_none_or(|len| len > buf_len)
        {
            Err(CryptoErrorCode::BufferTooSmall)?;
        }

        if data_len > max_msg_len(nonce_len) {
            Err(CryptoErrorCode::InvalidInput)?;
        }

        Ok(())
    }

    /// Check an AES-CCM decryption in place of `data_len` bytes: the message and the tag.
    pub(crate) fn check_decrypt_len(
        data_len: usize,
        nonce_len: usize,
        tag_len: usize,
    ) -> Result<(), CryptoError> {
        // Nothing to authenticate, or longer than AES-CCM takes
        if data_len < tag_len || data_len - tag_len > max_msg_len(nonce_len) {
            Err(CryptoErrorCode::InvalidInput)?;
        }

        Ok(())
    }
}
