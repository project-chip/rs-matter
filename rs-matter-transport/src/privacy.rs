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

//! Message privacy (Matter Core spec, "Privacy Processing"): the sender of a
//! group message may obfuscate the Message Counter and the Source and
//! Destination Node IDs of its header, so that an observer cannot link its
//! messages. The Message Flags, Session ID and Security Flags stay readable,
//! as a receiver needs them to find the group key that reveals the rest.

use crate::crypto::{
    self, Aead, CanonAeadKey, CanonAeadKeyRef, Crypto, CryptoError, Kdf, AEAD_TAG_LEN,
};
use crate::error::{PacketError, PacketErrorCode};
use crate::plain_hdr::MsgFlags;

/// Where the obfuscated part of the header starts: after the Message Flags,
/// Session ID and Security Flags.
const PRIVACY_HDR_OFFSET: usize = 4;

/// The longest obfuscated part: the Message Counter and two Node IDs.
const PRIVACY_HDR_MAX_LEN: usize = 4 + 8 + 8;

/// Where the part of the MIC that the privacy nonce ends with starts.
const NONCE_MIC_OFFSET: usize = 5;

/// Derive the privacy key of a group key from its operational key:
///
/// ```text
/// PrivacyKey = Crypto_KDF(
///     InputKey = EncryptionKey,
///     Salt     = [],
///     Info     = "PrivacyKey",
///     Length   = CRYPTO_SYMMETRIC_KEY_LENGTH_BITS)
/// ```
pub fn derive_privacy_key<C: Crypto>(
    crypto: C,
    op_key: CanonAeadKeyRef<'_>,
    privacy_key: &mut CanonAeadKey,
) -> Result<(), CryptoError> {
    crypto
        .kdf()?
        .expand(&[], op_key, b"PrivacyKey", privacy_key)
}

/// Obfuscate the header of the encrypted message `msg` with `privacy_key`,
/// or reveal an obfuscated one: the two are the same operation.
///
/// `msg` is the whole message, from its Message Flags to its MIC. The
/// obfuscation is AES-CTR with the privacy nonce, which is the Session ID
/// followed by bytes 5 to 15 of the MIC, so it can only be applied after the
/// payload has been encrypted, and must be undone before it is decrypted.
pub fn apply<C: Crypto>(
    crypto: C,
    privacy_key: CanonAeadKeyRef<'_>,
    msg: &mut [u8],
) -> Result<(), PacketError> {
    let flags = MsgFlags::from_bits_truncate(
        *msg.first()
            .ok_or_else(|| PacketError::new(PacketErrorCode::Invalid))?,
    );
    let len = privacy_hdr_len(flags);
    let end = PRIVACY_HDR_OFFSET + len;

    if msg.len() < end + AEAD_TAG_LEN {
        return Err(PacketErrorCode::Invalid.into());
    }

    let sess_id = u16::from_le_bytes([msg[1], msg[2]]);
    let nonce = privacy_nonce(sess_id, &msg[msg.len() - AEAD_TAG_LEN..]);

    // The keystream is the one AES-CCM encrypts its payload with, so CCM
    // without AAD whose tag is dropped is AES-CTR as the spec defines it
    let mut block = [0u8; PRIVACY_HDR_MAX_LEN + AEAD_TAG_LEN];
    block[..len].copy_from_slice(&msg[PRIVACY_HDR_OFFSET..end]);
    crypto
        .aead()
        .and_then(|mut cypher| {
            cypher.encrypt_in_place(
                privacy_key,
                nonce.reference(),
                &[],
                &mut block[..len + AEAD_TAG_LEN],
                len,
            )?;

            Ok(())
        })
        .map_err(|e| e.convert(PacketErrorCode::Crypto))?;
    msg[PRIVACY_HDR_OFFSET..end].copy_from_slice(&block[..len]);

    Ok(())
}

/// The privacy nonce: the Session ID, big-endian, followed by bytes 5 to 15
/// of the message's `mic`.
fn privacy_nonce(sess_id: u16, mic: &[u8]) -> crypto::AeadNonce {
    let mut nonce = crypto::AEAD_NONCE_ZEROED;
    let bytes = nonce.access_mut();
    bytes[..2].copy_from_slice(&sess_id.to_be_bytes());
    bytes[2..].copy_from_slice(&mic[NONCE_MIC_OFFSET..]);
    nonce
}

/// The length of the obfuscated part of a header with `flags`: the Message
/// Counter and whichever Node IDs the header has.
fn privacy_hdr_len(flags: MsgFlags) -> usize {
    let src = if flags.contains(MsgFlags::SRC_ADDR_PRESENT) {
        8
    } else {
        0
    };
    let dst = if flags.contains(MsgFlags::DSIZ_UNICAST_NODEID | MsgFlags::DSIZ_GROUPCAST_NODEID) {
        0
    } else if flags.contains(MsgFlags::DSIZ_UNICAST_NODEID) {
        8
    } else if flags.contains(MsgFlags::DSIZ_GROUPCAST_NODEID) {
        2
    } else {
        0
    };

    4 + src + dst
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::crypto::{test_only_crypto, CanonAeadKeyRef, AEAD_KEY_ZEROED};
    use crate::packet::PacketHdr;
    use crate::utils::storage::WriteBuf;

    use super::*;

    const OP_KEY: CanonAeadKeyRef = CanonAeadKeyRef::new(&[7; 16]);
    const PAYLOAD: &[u8] = b"hello";
    const SRC_NODE_ID: u64 = 0x0102_0304_0506_0708;

    /// A group message to group 0x0101, encrypted with `OP_KEY`, in `buf`.
    fn group_message(buf: &mut [u8]) -> (usize, usize) {
        let mut hdr = PacketHdr::new();
        hdr.plain.sess_id = 0x002a;
        hdr.plain.ctr = 0x1234_5678;
        hdr.plain.set_group_session(true);
        hdr.plain.set_privacy(true);
        hdr.plain.set_src_nodeid(Some(SRC_NODE_ID));
        hdr.plain.set_dst_groupcast_nodeid(Some(0x0101));
        hdr.proto.exch_id = 7;
        hdr.proto.proto_opcode = 8;

        let mut wb = WriteBuf::new_with(buf, PacketHdr::HDR_RESERVE, PacketHdr::HDR_RESERVE);
        unwrap!(wb.append(PAYLOAD));
        unwrap!(hdr.encode(test_only_crypto(), Some(OP_KEY), SRC_NODE_ID, &mut wb));
        (wb.get_start(), wb.get_tail())
    }

    fn privacy_key() -> CanonAeadKey {
        let mut key = AEAD_KEY_ZEROED;
        unwrap!(derive_privacy_key(test_only_crypto(), OP_KEY, &mut key));
        key
    }

    /// The privacy nonce vector of the CHIP SDK's `TestCryptoContext`.
    #[test]
    fn nonce_is_the_session_id_and_the_end_of_the_mic() {
        let mic = [
            0xc5, 0xa0, 0x06, 0x3a, 0xd5, 0xd2, 0x51, 0x81, 0x91, 0x40, 0x0d, 0xd6, 0x8c, 0x5c,
            0x16, 0x3b,
        ];
        let expected = [
            0x00, 0x2a, 0xd2, 0x51, 0x81, 0x91, 0x40, 0x0d, 0xd6, 0x8c, 0x5c, 0x16, 0x3b,
        ];

        assert_eq!(privacy_nonce(0x002a, &mic).access(), &expected);
    }

    /// Only the counter and the node IDs change, and applying twice gives the
    /// message back.
    #[test]
    fn obfuscates_counter_and_node_ids_only() {
        let mut buf = [0u8; PacketHdr::HDR_RESERVE + PAYLOAD.len() + PacketHdr::TAIL_RESERVE];
        let (start, end) = group_message(&mut buf);
        let original = buf;
        let key = privacy_key();

        unwrap!(apply(
            test_only_crypto(),
            key.reference(),
            &mut buf[start..end]
        ));
        // flags + session ID + security flags, then counter + source + group
        let hdr_end = start + PRIVACY_HDR_OFFSET + 4 + 8 + 2;
        assert_eq!(
            buf[start..start + PRIVACY_HDR_OFFSET],
            original[start..start + PRIVACY_HDR_OFFSET]
        );
        assert_ne!(
            buf[start + PRIVACY_HDR_OFFSET..hdr_end],
            original[start + PRIVACY_HDR_OFFSET..hdr_end]
        );
        assert_eq!(buf[hdr_end..end], original[hdr_end..end]);

        unwrap!(apply(
            test_only_crypto(),
            key.reference(),
            &mut buf[start..end]
        ));
        assert_eq!(buf, original);
    }

    /// The obfuscated part follows the header's Node IDs.
    #[test]
    fn privacy_header_length_follows_the_node_ids() {
        assert_eq!(privacy_hdr_len(MsgFlags::empty()), 4);
        assert_eq!(privacy_hdr_len(MsgFlags::SRC_ADDR_PRESENT), 12);
        assert_eq!(
            privacy_hdr_len(MsgFlags::SRC_ADDR_PRESENT | MsgFlags::DSIZ_GROUPCAST_NODEID),
            14
        );
        assert_eq!(
            privacy_hdr_len(MsgFlags::SRC_ADDR_PRESENT | MsgFlags::DSIZ_UNICAST_NODEID),
            20
        );
    }

    /// A message too short to hold its header and a MIC is rejected.
    #[test]
    fn rejects_a_message_without_room_for_the_mic() {
        let mut msg =
            [MsgFlags::SRC_ADDR_PRESENT.bits(); PRIVACY_HDR_OFFSET + 12 + AEAD_TAG_LEN - 1];
        assert!(apply(test_only_crypto(), OP_KEY, &mut msg).is_err());
        assert!(apply(test_only_crypto(), OP_KEY, &mut []).is_err());
    }
}
