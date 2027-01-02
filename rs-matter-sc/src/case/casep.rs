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

use rand_core::Rng;
use rs_matter_crypto::group_keys::{IpkKeySets, KeySet};

use crate::cert::{CertError, CertRef};
use crate::crypto::{
    self, canon, Aead, AeadNonceRef, CanonAeadKey, CanonAeadKeyRef, CanonPkcPublicKey,
    CanonPkcPublicKeyRef, CanonPkcSharedSecret, CanonPkcSignature, CanonPkcSignatureRef, Crypto,
    CryptoError, CryptoSensitive, Digest, Hash, HashRef, Kdf, PublicKey, SecretKey,
    SigningSecretKey, AEAD_CANON_KEY_LEN, AEAD_KEY_ZEROED, AEAD_TAG_LEN, AEAD_TAG_ZEROED, HASH_LEN,
    HASH_ZEROED, PKC_CANON_PUBLIC_KEY_LEN, PKC_PUBLIC_KEY_ZEROED, PKC_SHARED_SECRET_ZEROED,
};
use crate::error::{no_room, not_authenticated, ScError, ScErrorCode};
use crate::fabric::Fabric;
use crate::tlv::{Optional, TLVElement, TLVTag, TLVWrite};
use crate::transport::session::NocCatIds;
use crate::utils::epoch::UtcTime;
use crate::utils::init::{init, Init};
use crate::utils::storage::WriteBuf;

pub const CASE_RESUMPTION_ID_LEN: usize = 16;
pub const CASE_RANDOM_LEN: usize = 32;

pub const CASE_SESSION_KEYS_LEN: usize = AEAD_CANON_KEY_LEN * 3;

// TBEData2_Nonce per spec: "NCASE_Sigma2N"
const SIGMA2_NONCE: AeadNonceRef = AeadNonceRef::new(&[
    0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x32, 0x4e,
]);

// TBEData3_Nonce per spec: "NCASE_Sigma3N"
const SIGMA3_NONCE: AeadNonceRef = AeadNonceRef::new(&[
    0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x33, 0x4e,
]);

canon!(
    CASE_RESUMPTION_ID_LEN,
    CASE_RESUMPTION_ID_ZEROED,
    CaseResumptionId,
    CaseResumptionIdRef
);

canon!(
    CASE_RANDOM_LEN,
    CASE_RANDOM_ZEROED,
    CaseRandom,
    CaseRandomRef
);
canon!(
    CASE_SESSION_KEYS_LEN,
    CASE_SESSION_KEYS_ZEROED,
    CaseSessionKeys,
    CaseSessionKeysRef
);

/// The CASE protocol handler type used during the CASE handshake
pub struct CaseP<'a, C: Crypto + 'a> {
    /// The peer's session ID
    peer_sessid: u16,
    /// The local session ID
    local_sessid: u16,
    /// The local fabric index for this session
    local_fabric_idx: u8,
    /// The ECDH Shared Secret
    shared_secret: CanonPkcSharedSecret,
    /// Our ephemeral public key
    our_pub_key: CanonPkcPublicKey,
    /// The peer's ephemeral public key
    peer_pub_key: CanonPkcPublicKey,
    /// Index of the IPK key set in use
    ipk_keysetidx: u8,

    /// The `ResumptionID` in effect for this session — minted by the
    /// responder in [`Self::start`] and left zeroed on the initiator
    /// side. Retained here (rather than passed through as a local
    /// argument) so that the responder can seed the resumption cache
    /// after `Sigma3` validates in `handle_casesigma3`, without having
    /// to plumb the value through as an extra parameter.
    resumption_id: CaseResumptionId,
    /// The Transcript Hash
    tt: Optional<C::Hash<'a>>,
}

impl<'a, C: Crypto + 'a> CaseP<'a, C> {
    /// Create a new `CaseSession` instance
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            peer_sessid: 0,
            local_sessid: 0,
            local_fabric_idx: 0,
            shared_secret: PKC_SHARED_SECRET_ZEROED,
            our_pub_key: PKC_PUBLIC_KEY_ZEROED,
            peer_pub_key: PKC_PUBLIC_KEY_ZEROED,
            ipk_keysetidx: 0,
            resumption_id: CASE_RESUMPTION_ID_ZEROED,
            tt: Optional::none(),
        }
    }

    /// Return an in-place initializer for `CaseSession`
    pub fn init() -> impl Init<Self> {
        init!(Self {
            peer_sessid: 0,
            local_sessid: 0,
            local_fabric_idx: 0,
            shared_secret <- CanonPkcSharedSecret::init(),
            our_pub_key <- CanonPkcPublicKey::init(),
            peer_pub_key <- CanonPkcPublicKey::init(),
            ipk_keysetidx: 0,
            resumption_id <- CaseResumptionId::init(),
            tt <- Optional::init_none(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &mut self,
        crypto: &'a C,
        peer_sessid: u16,
        local_sessid: u16,
        local_fabric_idx: u8,
        ipk_keysetidx: u8,
        peer_pub_key: CanonPkcPublicKeyRef<'_>,
        request: &[u8],
        our_random_out: &mut CaseRandom,
        resumption_id_out: &mut CaseResumptionId,
        tt_hash_out: &mut Hash,
    ) -> Result<(), CryptoError> {
        self.peer_sessid = peer_sessid;
        self.local_sessid = local_sessid;
        self.local_fabric_idx = local_fabric_idx;
        self.ipk_keysetidx = ipk_keysetidx;

        self.peer_pub_key.load(peer_pub_key);

        let peer_pub_key = crypto.pub_key(peer_pub_key)?;

        // Create an ephemeral EC secret key
        let secret_key = crypto.generate_secret_key()?;

        secret_key.pub_key()?.write_canon(&mut self.our_pub_key)?;

        // Derive the Shared Secret
        secret_key.derive_shared_secret(&peer_pub_key, &mut self.shared_secret)?;
        //        println!("Derived secret: {:x?} len: {}", secret, len);

        let mut rand = crypto.rand()?;

        rand.fill_bytes(our_random_out.access_mut());
        rand.fill_bytes(resumption_id_out.access_mut());
        // Mirror onto `self.resumption_id` so `handle_casesigma3`
        // (which fires after this method returns) can seed the
        // resumption cache without having to smuggle the value through
        // its call graph.
        self.resumption_id.load(resumption_id_out.reference());

        self.tt = Optional::some(crypto.hash()?);
        self.update_tt(request)?;

        self.current_tt_hash(tt_hash_out)?;

        Ok(())
    }

    /// Initialize the CASE initiator state for Sigma1.
    ///
    /// Generates ephemeral keypair, initiator random, and destination ID.
    /// Returns the ephemeral secret key — caller (`CaseInitiator`) retains it
    /// for ECDH during `process_sigma2`, matching the PASE pattern where
    /// initiator-specific state lives on `PaseInitiator`, not on `Spake2P`.
    ///
    /// The transcript hash is initialized but left empty; the caller is responsible
    /// for feeding the serialized Sigma1 TLV bytes via `update_tt`.
    pub fn start_initiator(
        &mut self,
        crypto: &'a C,
        fabric: &Fabric,
        peer_node_id: u64,
        local_sessid: u16,
        initiator_random_out: &mut CaseRandom,
        destination_id_out: &mut Hash,
    ) -> Result<C::SecretKey<'a>, ScError> {
        self.local_sessid = local_sessid;
        self.local_fabric_idx = fabric.fab_idx().get();

        // Create an ephemeral EC secret key
        let secret_key = crypto.generate_secret_key()?;
        secret_key.pub_key()?.write_canon(&mut self.our_pub_key)?;

        self.ipk_keysetidx = fabric.ipks().dest_id_keysetidx();

        // Generate initiator random
        let mut rand = crypto.rand()?;
        rand.fill_bytes(initiator_random_out.access_mut());

        // Compute the destination ID for the peer node
        fabric
            .compute_dest_id(
                crypto,
                initiator_random_out.access(),
                peer_node_id,
                destination_id_out,
            )
            // Only the crypto can fail, as the root certificate was checked with the fabric
            .map_err(|err| err.convert(ScErrorCode::Crypto))?;

        // Initialize transcript hash; caller feeds Sigma1 TLV bytes in via update_tt
        self.tt = Optional::some(crypto.hash()?);

        Ok(secret_key)
    }

    /// Decrypt the Sigma2 TBE payload.
    ///
    /// Performs ECDH, derives S2K, updates the transcript hash with raw Sigma2,
    /// and decrypts TBE2 in-place. Symmetric with `sigma3_decrypt`.
    #[allow(clippy::too_many_arguments)]
    pub fn sigma2_decrypt(
        &mut self,
        crypto: &'a C,
        fabric: &Fabric,
        secret_key: &C::SecretKey<'a>,
        raw_sigma2_payload: &[u8],
        peer_random: CaseRandomRef<'_>,
        peer_sessid: u16,
        peer_eph_pub_key: CanonPkcPublicKeyRef<'_>,
        encrypted2: &mut [u8],
    ) -> Result<usize, ScError> {
        self.peer_sessid = peer_sessid;
        self.peer_pub_key.load(peer_eph_pub_key);

        // ECDH: derive shared secret using the initiator's retained secret key
        let peer_pub_key_obj = crypto.pub_key(peer_eph_pub_key)?;
        secret_key.derive_shared_secret(&peer_pub_key_obj, &mut self.shared_secret)?;

        // Get transcript hash (Sigma1 only at this point)
        let mut tt_hash = HASH_ZEROED;
        self.current_tt_hash(&mut tt_hash)?;

        // Derive S2K
        let mut sigma2_key = AEAD_KEY_ZEROED;
        self.compute_sigma2_key(
            crypto,
            self.ipk(fabric.ipks())?.op_key(),
            peer_random,
            peer_eph_pub_key,
            tt_hash.reference(),
            &mut sigma2_key,
        )?;

        // Add raw Sigma2 to transcript hash
        self.update_tt(raw_sigma2_payload)?;

        // Decrypt TBE2
        let encrypted_len = encrypted2.len();
        let mut cypher = crypto.aead()?;
        cypher
            .decrypt_in_place(sigma2_key.reference(), SIGMA2_NONCE, &[], encrypted2)
            .map_err(|err| err.convert(ScErrorCode::InvalidMessage))?;

        Ok(encrypted_len - crypto::AEAD_TAG_LEN)
    }

    pub fn local_fabric_idx(&self) -> u8 {
        self.local_fabric_idx
    }

    pub fn peer_sessid(&self) -> u16 {
        self.peer_sessid
    }

    pub fn local_sessid(&self) -> u16 {
        self.local_sessid
    }

    /// The ECDH shared secret produced during Sigma1/2 by
    /// [`Self::sigma2_decrypt`] (initiator) or [`Self::sigma1_decrypt`]
    /// (responder). Preserved on the completed [`Session`](crate::transport::session::Session)
    /// so the CASE resumption cache can populate its
    /// [`ResumableSession::shared_secret`](crate::case::ResumableSession::shared_secret)
    /// field.
    pub fn shared_secret(&self) -> crate::crypto::CanonPkcSharedSecretRef<'_> {
        self.shared_secret.reference()
    }
    /// The `ResumptionID` minted by the responder in [`Self::start`].
    /// Meaningful only on the responder side; on the initiator side the
    /// resumption id is captured directly from `TBEData2` and never
    /// touches [`Self::start`], so this returns a zeroed value.
    ///
    /// Only consumed when seeding the resumption cache.
    #[cfg(feature = "case-resumption")]
    pub fn resumption_id(&self) -> CaseResumptionIdRef<'_> {
        self.resumption_id.reference()
    }
    pub fn our_pub_key(&self) -> CanonPkcPublicKeyRef<'_> {
        self.our_pub_key.reference()
    }

    pub fn update_tt(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        unwrap!(self.tt.as_opt_mut()).update(data)
    }

    pub fn current_tt_hash(&mut self, out: &mut Hash) -> Result<(), CryptoError> {
        unwrap!(self.tt.as_opt_mut()).finish_current(out)
    }

    /// Get the Sigma2 encrypted data
    ///
    /// # Arguments
    /// - `fabric` - The local fabric
    /// - `our_random` - Our random value
    /// - `our_hash` - Our transcript hash
    /// - `signature` - Our signature
    /// - `resumption_id` - The resumption ID
    /// - `out` - The output buffer to write the encrypted data to
    ///
    /// # Returns
    /// - `Ok(usize)` - The length of the encrypted data written to `out`
    /// - `Err` - If an error occurred during the process
    #[allow(clippy::too_many_arguments)]
    pub fn sigma2_encrypt(
        &self,
        crypto: &C,
        fabric: &Fabric,
        our_random: CaseRandomRef<'_>,
        our_hash: HashRef<'_>,
        signature: CanonPkcSignatureRef<'_>,
        resumption_id: CaseResumptionIdRef<'_>,
        out: &mut [u8],
    ) -> Result<usize, ScError> {
        let mut sigma2_key = AEAD_KEY_ZEROED;
        self.compute_sigma2_key(
            crypto,
            self.ipk(fabric.ipks())?.op_key(),
            our_random,
            self.our_pub_key.reference(),
            our_hash,
            &mut sigma2_key,
        )?;

        let mut tw = WriteBuf::new(out);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), fabric.noc())?;
        if !fabric.icac().is_empty() {
            tw.str(&TLVTag::Context(2), fabric.icac())?
        };
        tw.str(&TLVTag::Context(3), signature.access())?;
        tw.str(&TLVTag::Context(4), resumption_id.access())?;
        tw.end_container()?;

        //println!("TBE is {:x?}", write_buf.as_borrow_slice());
        //        let nonce = GenericArray::from_slice(&nonce);
        //        type AesCcm = Ccm<Aes128, U16, U13>;
        //        let cipher = AesCcm::new(GenericArray::from_slice(key));

        tw.append(AEAD_TAG_ZEROED.access()).map_err(no_room)?;
        let cipher_text = tw.as_mut_slice();

        let mut cypher = crypto.aead()?;

        cypher.encrypt_in_place(
            sigma2_key.reference(),
            SIGMA2_NONCE,
            &[],
            cipher_text,
            cipher_text.len() - AEAD_TAG_LEN,
        )?;

        Ok(tw.as_slice().len())
    }

    /// Get the Sigma2 signature
    ///
    /// # Arguments
    /// - `fabric` - The local fabric
    /// - `tmp_buf` - A temporary buffer for constructing the signature
    /// - `signature` - The output buffer to write the signature to
    ///
    /// # Returns
    /// - `Ok(())` - If the signature was successfully generated
    /// - `Err` - If an error occurred during the process
    pub fn compute_sigma2_signature(
        &self,
        crypto: &C,
        fabric: &Fabric,
        tmp_buf: &mut [u8],
        signature: &mut CanonPkcSignature,
    ) -> Result<(), ScError> {
        let mut tw = WriteBuf::new(tmp_buf);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), fabric.noc())?;
        if !fabric.icac().is_empty() {
            tw.str(&TLVTag::Context(2), fabric.icac())?;
        }
        tw.str(&TLVTag::Context(3), self.our_pub_key.access())?;
        tw.str(&TLVTag::Context(4), self.peer_pub_key.access())?;
        tw.end_container()?;
        //println!("TBS is {:x?}", write_buf.as_borrow_slice());

        let fabric_secret = crypto.secret_key(fabric.secret_key())?;
        fabric_secret.sign(tw.as_slice(), signature)?;

        Ok(())
    }

    /// The IPK key set of this handshake; an error if it is gone since.
    fn ipk<'k>(&self, ipks: IpkKeySets<'k>) -> Result<&'k KeySet, ScError> {
        ipks.get(self.ipk_keysetidx)
            .ok_or(ScErrorCode::NoFabric.into())
    }

    /// Get the Sigma2 key
    ///
    /// # Arguments
    /// - `ipk` - The IPK
    /// - `responder_random` - The responder's random value
    /// - `responder_eph_pub_key` - The responder's ephemeral public key
    /// - `tt_hash` - The transcript hash
    /// - `key` - The output buffer to write the Sigma2 key to
    ///
    /// # Returns
    /// - `Ok(())` - If the Sigma2 key was successfully derived
    /// - `Err` - If an error occurred during the process
    fn compute_sigma2_key(
        &self,
        crypto: &C,
        ipk: CanonAeadKeyRef<'_>,
        responder_random: CaseRandomRef<'_>,
        responder_eph_pub_key: CanonPkcPublicKeyRef<'_>,
        tt_hash: HashRef<'_>,
        key: &mut CanonAeadKey,
    ) -> Result<(), CryptoError> {
        const S2K_INFO: [u8; 6] = [0x53, 0x69, 0x67, 0x6d, 0x61, 0x32];

        let mut salt = CryptoSensitive::<
            { AEAD_CANON_KEY_LEN + 32 + PKC_CANON_PUBLIC_KEY_LEN + HASH_LEN },
        >::new();

        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..AEAD_CANON_KEY_LEN].copy_from_slice(ipk.access());
        salt_access[AEAD_CANON_KEY_LEN..][..32].copy_from_slice(responder_random.access());
        salt_access[AEAD_CANON_KEY_LEN..][32..][..PKC_CANON_PUBLIC_KEY_LEN]
            .copy_from_slice(responder_eph_pub_key.access());
        salt_access[AEAD_CANON_KEY_LEN..][32..][PKC_CANON_PUBLIC_KEY_LEN..]
            .copy_from_slice(tt_hash.access());

        crypto.kdf()?.expand(
            salt.access(),
            self.shared_secret.reference(),
            &S2K_INFO,
            key,
        )?;
        //        println!("Sigma2Key: key: {:x?}", key);

        Ok(())
    }

    /// Validate the certificate chain of the peer
    ///
    /// # Arguments
    /// - `crypto` - The crypto provider
    /// - `time` - The current UTC time for validating certificate validity periods
    /// - `fabric` - The local fabric
    /// - `noc` - The Node Operational Certificate
    /// - `icac` - The Intermediate Certificate Authority Certificate (optional)
    /// - `tmp_buf` - A temporary buffer for certificate validation
    ///
    /// # Returns
    /// - `Ok((node_id, cat_ids))` - Who the peer is, if the certificate chain is valid
    /// - `Err` - `NotAuthenticated` if the certificate chain is invalid
    pub fn validate_certs(
        &self,
        crypto: &C,
        time: UtcTime,
        fabric: &Fabric,
        noc: &CertRef,
        icac: Option<&CertRef>,
        tmp_buf: &mut [u8],
    ) -> Result<(u64, NocCatIds), ScError> {
        let peer = Self::verify_chain(crypto, time, fabric, noc, icac, tmp_buf)
            .map_err(not_authenticated)?;

        if peer.is_none() {
            warn!("A certificate of the peer is for another fabric");
        }

        Ok(peer.ok_or(ScErrorCode::NotAuthenticated)?)
    }

    /// Verify the certificate chain of the peer, and read who it is.
    ///
    /// Returns `None` if one of the certificates is for another fabric.
    fn verify_chain(
        crypto: &C,
        time: UtcTime,
        fabric: &Fabric,
        noc: &CertRef,
        icac: Option<&CertRef>,
        tmp_buf: &mut [u8],
    ) -> Result<Option<(u64, NocCatIds)>, CertError> {
        let mut verifier = noc.verify_chain_start(crypto, time);

        if noc.get_fabric_id()? != fabric.fabric_id() {
            return Ok(None);
        }

        if let Some(icac) = icac {
            // The fabric ID is optional in an ICAC
            if icac
                .get_fabric_id_opt()?
                .is_some_and(|fabric_id| fabric_id != fabric.fabric_id())
            {
                return Ok(None);
            }

            verifier = verifier.add_cert(icac, tmp_buf)?;
        }

        verifier
            .add_cert(&CertRef::new(TLVElement::new(fabric.root_ca())), tmp_buf)?
            .finalise(tmp_buf)?;

        let mut cat_ids = NocCatIds::default();
        noc.get_cat_ids(&mut cat_ids)?;

        Ok(Some((noc.get_node_id()?, cat_ids)))
    }

    /// Validate the Sigma3 signature
    ///
    /// # Arguments
    /// - `noc` - The Node Operational Certificate as raw bytes
    /// - `icac` - The Intermediate Certificate Authority Certificate as raw bytes (optional)
    /// - `noc_cert` - The Node Operational Certificate reference
    /// - `signature` - The signature to validate
    /// - `tmp_buf` - A temporary buffer for signature validation
    ///
    /// # Returns
    /// - `Ok(())` - If the signature is valid
    /// - `Err` - `NotAuthenticated` if the signature is invalid, or another error
    pub fn validate_peer_tbs_signature(
        &self,
        crypto: &C,
        noc: &[u8],
        icac: Option<&[u8]>,
        noc_cert: &CertRef,
        signature: CanonPkcSignatureRef<'_>,
        tmp_buf: &mut [u8],
    ) -> Result<(), ScError> {
        let mut tw = WriteBuf::new(tmp_buf);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), noc)?;
        if let Some(icac) = icac {
            tw.str(&TLVTag::Context(2), icac)?;
        }
        tw.str(&TLVTag::Context(3), self.peer_pub_key.access())?;
        tw.str(&TLVTag::Context(4), self.our_pub_key.access())?;
        tw.end_container()?;

        let pub_key = noc_cert.pubkey().map_err(not_authenticated)?;
        let pub_key = crypto.pub_key(CanonPkcPublicKeyRef::try_new(pub_key)?)?;
        if !pub_key.verify(tw.as_slice(), signature)? {
            warn!("The signature of the peer does not verify");
            Err(ScErrorCode::NotAuthenticated)?;
        }

        Ok(())
    }

    /// Get the session keys
    ///
    /// # Arguments
    /// - `ipks` - The fabric's IPK key sets; the one matched in Sigma1 is used
    /// - `keys` - The output buffer to write the session keys to
    ///
    /// # Returns
    /// - `Ok(())` - If the session keys were successfully derived
    /// - `Err` - If an error occurred during the process
    pub fn compute_session_keys(
        &mut self,
        crypto: &C,
        ipks: IpkKeySets<'_>,
        keys: &mut CaseSessionKeys,
    ) -> Result<(), ScError> {
        const SEKEYS_INFO: [u8; 11] = [
            0x53, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x4b, 0x65, 0x79, 0x73,
        ];

        let mut tt_hash = HASH_ZEROED;
        self.current_tt_hash(&mut tt_hash)?;

        let mut salt = CryptoSensitive::<{ AEAD_CANON_KEY_LEN + HASH_LEN }>::new();

        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..AEAD_CANON_KEY_LEN].copy_from_slice(self.ipk(ipks)?.op_key().access());
        salt_access[AEAD_CANON_KEY_LEN..].copy_from_slice(tt_hash.access());

        //        println!("Session Key: salt: {:x?}, len: {}", salt, salt.len());

        crypto.kdf()?.expand(
            salt.access(),
            self.shared_secret.reference(),
            &SEKEYS_INFO,
            keys,
        )?;
        //        println!("Session Key: key: {:x?}", key);

        Ok(())
    }

    /// Compute the Sigma3 TBSData3 and sign it with the fabric's operational secret key.
    ///
    /// TBSData3 structure (TLV):
    /// - Tag 1: initiator NOC
    /// - Tag 2: initiator ICAC (optional — omitted if empty)
    /// - Tag 3: initiator ephemeral public key (sender)
    /// - Tag 4: responder ephemeral public key (receiver)
    ///
    /// # Arguments
    /// - `crypto` - The crypto provider
    /// - `fabric` - The local fabric
    /// - `tmp_buf` - A temporary buffer for constructing the TBS data
    /// - `signature` - The output buffer to write the signature to
    ///
    /// # Returns
    /// - `Ok(())` - If the signature was successfully generated
    /// - `Err` - If an error occurred during the process
    pub fn compute_sigma3_signature(
        &self,
        crypto: &C,
        fabric: &Fabric,
        tmp_buf: &mut [u8],
        signature: &mut CanonPkcSignature,
    ) -> Result<(), ScError> {
        let mut tw = WriteBuf::new(tmp_buf);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), fabric.noc())?;
        if !fabric.icac().is_empty() {
            tw.str(&TLVTag::Context(2), fabric.icac())?;
        }
        tw.str(&TLVTag::Context(3), self.our_pub_key.access())?;
        tw.str(&TLVTag::Context(4), self.peer_pub_key.access())?;
        tw.end_container()?;

        let fabric_secret = crypto.secret_key(fabric.secret_key())?;
        fabric_secret.sign(tw.as_slice(), signature)?;

        Ok(())
    }

    /// Encrypt the Sigma3 TBE3 payload with S3K.
    ///
    /// Builds the TBE3 plaintext (NOC + ICAC + signature), appends an AEAD tag slot,
    /// and encrypts in-place. Returns the total ciphertext length (plaintext + tag).
    ///
    /// TBE3 plaintext structure (TLV):
    /// - Tag 1: initiator NOC
    /// - Tag 2: initiator ICAC (optional — omitted if empty)
    /// - Tag 3: signature
    ///
    /// # Arguments
    /// - `crypto` - The crypto provider
    /// - `fabric` - The local fabric
    /// - `signature` - The Sigma3 signature
    /// - `out` - The output buffer to write the encrypted data to
    ///
    /// # Returns
    /// - `Ok(usize)` - The length of the encrypted data written to `out`
    /// - `Err` - If an error occurred during the process
    pub fn sigma3_encrypt(
        &mut self,
        crypto: &C,
        fabric: &Fabric,
        signature: CanonPkcSignatureRef<'_>,
        out: &mut [u8],
    ) -> Result<usize, ScError> {
        let mut sigma3_key = AEAD_KEY_ZEROED;
        self.compute_sigma3_key(crypto, self.ipk(fabric.ipks())?.op_key(), &mut sigma3_key)?;

        let mut tw = WriteBuf::new(out);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), fabric.noc())?;
        if !fabric.icac().is_empty() {
            tw.str(&TLVTag::Context(2), fabric.icac())?;
        }
        tw.str(&TLVTag::Context(3), signature.access())?;
        tw.end_container()?;

        tw.append(AEAD_TAG_ZEROED.access()).map_err(no_room)?;
        let cipher_text = tw.as_mut_slice();

        let mut cypher = crypto.aead()?;

        cypher.encrypt_in_place(
            sigma3_key.reference(),
            SIGMA3_NONCE,
            &[],
            cipher_text,
            cipher_text.len() - AEAD_TAG_LEN,
        )?;

        Ok(tw.as_slice().len())
    }

    /// Get the Sigma3 decrypted data
    ///
    /// # Arguments
    /// - `ipks` - The fabric's IPK key sets; the one matched in Sigma1 is used
    /// - `encrypted` - The encrypted data to decrypt
    ///
    /// # Returns
    /// - `Ok(usize)` - The length of the decrypted data
    /// - `Err` - If an error occurred during the process
    pub fn sigma3_decrypt(
        &mut self,
        crypto: &C,
        ipks: IpkKeySets<'_>,
        encrypted: &mut [u8],
    ) -> Result<usize, ScError> {
        let mut sigma3_key = AEAD_KEY_ZEROED;
        self.compute_sigma3_key(crypto, self.ipk(ipks)?.op_key(), &mut sigma3_key)?;
        // println!("Sigma3 Key: {:x?}", sigma3_key);

        let encrypted_len = encrypted.len();

        let mut cypher = crypto.aead()?;

        cypher
            .decrypt_in_place(sigma3_key.reference(), SIGMA3_NONCE, &[], encrypted)
            .map_err(|err| err.convert(ScErrorCode::InvalidMessage))?;

        Ok(encrypted_len - crypto::AEAD_TAG_LEN)
    }

    /// Get the Sigma3 key
    ///
    /// # Arguments
    /// - `ipk` - The IPK
    /// - `key` - The output buffer to write the Sigma3 key to
    ///
    /// # Returns
    /// - `Ok(())` - If the Sigma3 key was successfully derived
    /// - `Err` - If an error occurred during the process
    fn compute_sigma3_key(
        &mut self,
        crypto: &C,
        ipk: CanonAeadKeyRef<'_>,
        key: &mut CanonAeadKey,
    ) -> Result<(), CryptoError> {
        const S3K_INFO: [u8; 6] = [0x53, 0x69, 0x67, 0x6d, 0x61, 0x33];

        let mut tt_hash = HASH_ZEROED;
        self.current_tt_hash(&mut tt_hash)?;

        let mut salt = CryptoSensitive::<{ AEAD_CANON_KEY_LEN + HASH_LEN }>::new();

        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..AEAD_CANON_KEY_LEN].copy_from_slice(ipk.access());
        salt_access[AEAD_CANON_KEY_LEN..].copy_from_slice(tt_hash.access());

        //        println!("Sigma3Key: salt: {:x?}, len: {}", salt, salt.len());

        crypto.kdf()?.expand(
            salt.access(),
            self.shared_secret.reference(),
            &S3K_INFO,
            key,
        )?;
        //        println!("Sigma3Key: key: {:x?}", key);

        Ok(())
    }
}

// ============================================================================
// CASE session resumption primitives.
//
// These are module-scoped helpers (not methods on `CaseP`) because the
// resumption path is stateless with respect to the transcript-hash /
// shared-secret / ephemeral-key state that `CaseP` carries during a full
// handshake — everything a resumption needs comes from the cached
// [`ResumableSession`](crate::case::ResumableSession) record and
// from the incoming `Sigma1.initiatorRandom`.
//
// The whole block lives behind `case-resumption` in an inner `mod resume`
// (re-exported into this module's namespace) so the feature can be gated
// once rather than per item.
// ============================================================================

#[cfg(feature = "case-resumption")]
pub(super) use resume::*;

#[cfg(feature = "case-resumption")]
mod resume {
    use super::*;

    /// Nonce `NCASE_SigmaS1` used for `InitiatorResume1MIC`.
    pub(in crate::case) const RESUME1_MIC_NONCE: AeadNonceRef = AeadNonceRef::new(&[
        0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x53, 0x31,
    ]);

    /// Nonce `NCASE_SigmaS2` used for `Sigma2ResumeMIC`.
    pub(in crate::case) const RESUME2_MIC_NONCE: AeadNonceRef = AeadNonceRef::new(&[
        0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x53, 0x32,
    ]);

    /// KDF info string `"Sigma1_Resume"`.
    const S1RK_INFO: &[u8] = b"Sigma1_Resume";

    /// KDF info string `"Sigma2_Resume"`.
    const S2RK_INFO: &[u8] = b"Sigma2_Resume";

    /// KDF info string `"SessionResumptionKeys"` — distinct from the
    /// regular `"SessionKeys"` info used at the end of a full handshake.
    const RESUMPTION_SEKEYS_INFO: &[u8] = b"SessionResumptionKeys";

    /// Which resumption AEAD key to derive.
    #[derive(Copy, Clone)]
    pub(in crate::case) enum ResumeKeyKind {
        /// `S1RK` — protects `InitiatorResume1MIC` on Sigma1.
        S1rk,
        /// `S2RK` — protects `Sigma2ResumeMIC` on Sigma2_Resume.
        S2rk,
    }

    impl ResumeKeyKind {
        const fn info(self) -> &'static [u8] {
            match self {
                Self::S1rk => S1RK_INFO,
                Self::S2rk => S2RK_INFO,
            }
        }
    }

    /// Derive the 128-bit `S1RK`/`S2RK` resumption AEAD key from the
    /// long-lived `shared_secret`, `initiator_random` and the
    /// `resumption_id` in effect for that side (old ID for `S1RK`, new ID
    /// for `S2RK`). Salt = `initiator_random || resumption_id`.
    pub(in crate::case) fn derive_resume_key<C: Crypto>(
        crypto: &C,
        kind: ResumeKeyKind,
        shared_secret: crate::crypto::CanonPkcSharedSecretRef<'_>,
        initiator_random: CaseRandomRef<'_>,
        resumption_id: CaseResumptionIdRef<'_>,
        out: &mut CanonAeadKey,
    ) -> Result<(), CryptoError> {
        let mut salt = CryptoSensitive::<{ CASE_RANDOM_LEN + CASE_RESUMPTION_ID_LEN }>::new();
        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..CASE_RANDOM_LEN].copy_from_slice(initiator_random.access());
        salt_access[CASE_RANDOM_LEN..].copy_from_slice(resumption_id.access());

        crypto
            .kdf()?
            .expand(salt.access(), shared_secret, kind.info(), out)
    }

    /// Compute a `Resume{1,2}MIC` — the 16-byte AES-CCM tag over empty
    /// plaintext and empty AAD. AES-CCM with a zero-length plaintext
    /// returns a ciphertext that is exactly the tag.
    pub(in crate::case) fn compute_resume_mic<C: Crypto>(
        crypto: &C,
        key: CanonAeadKeyRef<'_>,
        nonce: AeadNonceRef<'_>,
        out: &mut [u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        let mut buf = [0u8; AEAD_TAG_LEN];
        let mut cypher = crypto.aead()?;
        let ct = cypher.encrypt_in_place(key, nonce, &[], &mut buf, 0)?;

        // AES-CCM(plaintext="") produces `AEAD_TAG_LEN` bytes of tag and
        // nothing else
        out.copy_from_slice(ct);

        Ok(())
    }

    /// Verify a `Resume{1,2}MIC`. Returns `Ok(())` on success and an error
    /// (from the AEAD backend) on tag mismatch.
    pub(in crate::case) fn verify_resume_mic<C: Crypto>(
        crypto: &C,
        key: CanonAeadKeyRef<'_>,
        nonce: AeadNonceRef<'_>,
        mic: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        let mut buf = [0u8; AEAD_TAG_LEN];
        buf.copy_from_slice(mic);
        let mut cypher = crypto.aead()?;
        // The plaintext is empty, so there is nothing to look at
        cypher.decrypt_in_place(key, nonce, &[], &mut buf)?;

        Ok(())
    }

    /// Derive the three resumption session keys (`I2RKey || R2IKey ||
    /// AttestationChallenge`) from the long-lived `shared_secret`,
    /// `initiator_random` and the Sigma1 `resumption_id` (the current
    /// pre-rotation ID). Note the info string and salt differ from the
    /// regular `compute_session_keys` used at the end of a full
    /// handshake.
    pub(in crate::case) fn compute_resumption_session_keys<C: Crypto>(
        crypto: &C,
        shared_secret: crate::crypto::CanonPkcSharedSecretRef<'_>,
        initiator_random: CaseRandomRef<'_>,
        resumption_id: CaseResumptionIdRef<'_>,
        keys: &mut CaseSessionKeys,
    ) -> Result<(), CryptoError> {
        let mut salt = CryptoSensitive::<{ CASE_RANDOM_LEN + CASE_RESUMPTION_ID_LEN }>::new();
        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..CASE_RANDOM_LEN].copy_from_slice(initiator_random.access());
        salt_access[CASE_RANDOM_LEN..].copy_from_slice(resumption_id.access());

        crypto
            .kdf()?
            .expand(salt.access(), shared_secret, RESUMPTION_SEKEYS_INFO, keys)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::cert::gen::{CertGenerator, CertType, IssuerDN, SubjectDN, VALID_FOREVER};
    use crate::cert::MAX_CERT_TLV_AND_ASN1_LEN;
    use crate::crypto::{
        test_only_crypto, CanonPkcPublicKey, CanonPkcSecretKey, CanonPkcSignature, PublicKey,
        SecretKey, SigningSecretKey,
    };
    use crate::fabric::Fabrics;

    use super::*;

    const FABRIC_ID: u64 = 0xABCD_EF12_3456;
    const NODE_ID: u64 = 1;
    const RCAC_ID: u64 = 10;
    const ICAC_ID: u64 = 20;

    /// Put a string in place of the number of the subject's fabric ID
    fn malform_fabric_id(cert: &mut [u8]) {
        // Context tag 21, as a u64 and as a UTF-8 string of 7 octets, both 10 octets long
        let mut number = [0x27, 21, 0, 0, 0, 0, 0, 0, 0, 0];
        number[2..].copy_from_slice(&FABRIC_ID.to_le_bytes());
        let string = *b"\x2C\x15\x070000000";

        // The subject comes after the issuer
        let pos = cert.windows(10).rposition(|w| w == number).unwrap();
        cert[pos..][..10].copy_from_slice(&string);
    }

    #[test]
    fn icac_with_malformed_fabric_id_is_refused() {
        let crypto = test_only_crypto();

        let rcac_key = crypto.generate_secret_key().unwrap();
        let icac_key = crypto.generate_secret_key().unwrap();
        let noc_key = crypto.generate_secret_key().unwrap();

        let [rcac_pub, icac_pub, noc_pub] = [&rcac_key, &icac_key, &noc_key].map(|key| {
            let mut pub_key = CanonPkcPublicKey::new();
            key.pub_key().unwrap().write_canon(&mut pub_key).unwrap();
            pub_key
        });

        let ca = |ca_id| SubjectDN {
            node_id: None,
            fabric_id: Some(FABRIC_ID),
            cat_ids: &[],
            ca_id: Some(ca_id),
        };
        let issuer = |ca_id| IssuerDN {
            ca_id: Some(ca_id),
            fabric_id: Some(FABRIC_ID),
            is_rcac: ca_id == RCAC_ID,
        };

        let mut rcac = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let len = CertGenerator::new(&mut rcac)
            .generate(
                &crypto,
                CertType::Rcac,
                &[1],
                VALID_FOREVER,
                ca(RCAC_ID),
                issuer(RCAC_ID),
                rcac_pub.reference(),
                None,
                &rcac_key,
            )
            .unwrap();
        let rcac = &rcac[..len];

        let mut icac = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let len = CertGenerator::new(&mut icac)
            .generate(
                &crypto,
                CertType::Icac,
                &[1],
                VALID_FOREVER,
                ca(ICAC_ID),
                issuer(RCAC_ID),
                icac_pub.reference(),
                Some(rcac_pub.reference()),
                &rcac_key,
            )
            .unwrap();
        let icac = &mut icac[..len];

        let mut noc = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let len = CertGenerator::new(&mut noc)
            .generate(
                &crypto,
                CertType::Noc,
                &[1],
                VALID_FOREVER,
                SubjectDN {
                    node_id: Some(NODE_ID),
                    ca_id: None,
                    ..ca(ICAC_ID)
                },
                issuer(ICAC_ID),
                noc_pub.reference(),
                Some(icac_pub.reference()),
                &icac_key,
            )
            .unwrap();
        let noc = &noc[..len];

        let mut secret_key = CanonPkcSecretKey::new();
        noc_key.write_canon(&mut secret_key).unwrap();

        let mut fabrics = Fabrics::new();
        let fabric = fabrics
            .add(
                &crypto,
                secret_key.reference(),
                rcac,
                noc,
                icac,
                None,
                0xFFF1,
                NODE_ID,
            )
            .unwrap();

        let validate = |icac: &[u8]| {
            CaseP::new().validate_certs(
                &crypto,
                UtcTime::LastKnown(0),
                fabric,
                &CertRef::new(TLVElement::new(noc)),
                Some(&CertRef::new(TLVElement::new(icac))),
                &mut [0; MAX_CERT_TLV_AND_ASN1_LEN],
            )
        };

        assert_eq!(validate(icac).unwrap(), (NODE_ID, NocCatIds::default()));

        malform_fabric_id(icac);

        // Sign it again, so that only the fabric ID is wrong
        let mut asn1 = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let len = CertRef::new(TLVElement::new(icac))
            .as_asn1(&mut asn1)
            .unwrap();
        let mut signature = CanonPkcSignature::new();
        rcac_key.sign(&asn1[..len], &mut signature).unwrap();

        // The signature is the last element, ahead of the end of the cert
        let end = icac.len() - 1;
        icac[end - signature.access().len()..end].copy_from_slice(signature.access());

        assert_eq!(
            validate(icac).unwrap_err().code(),
            ScErrorCode::NotAuthenticated
        );
    }
}
