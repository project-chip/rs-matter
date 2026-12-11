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

//! A RustCrypto backend for the crypto traits
//!
//! Besides implementation of the main `Crypto` trait, this module obviously also provides
//! implementations for various other crypto traits defined in the `crypto` module.
//! These implementations are as generic as possible
//! (i.e., not tied to a specific RustCrypto curve or algorithm)
//! but rather - **coded against the generic RustCrypto traits**
//! describing the notions of ciphers, digests, AEAD, elliptic-curves and so on.
//!
//! This is a deliberate decision which - while increasing a bit the implementation complexity -
//! allows the user to more easily implement hardware acceleration for specific algorithms/curves
//! **IF** the hardware-accelerated algorithm implementation already implements the corresponding
//! RustCrypto traits, because in that case the HW-accelerated algorithm should be piossible to reuse
//! as-is, without additional adaptation.
//!
//! For example, the ESP32 `esp-hal` crate does provide hardware accelerated implementations of AES and SHA-256,
//! and those implementations do implement the corresponding RustCrypto traits, so in that case it should be possible
//! to reuse those implementations with a variation of this backend with no or minimal adaptation.

use core::convert::TryInto;
use core::marker::PhantomData;
use core::ops::{Add, Mul, Neg};

use ccm::{Ccm, NonceSize, TagSize};

use crypto_bigint::NonZero;

use digest::Digest as _;

use ecdsa::{der, DigestAlgorithm, EcdsaCurve, Signature, SigningKey, VerifyingKey};

use elliptic_curve::array::ArraySize;
use elliptic_curve::ops::Invert;
use elliptic_curve::sec1::{FromSec1Point, Sec1Point, ToSec1Point};
use elliptic_curve::subtle::CtOption;
use elliptic_curve::{
    AffinePoint, CurveArithmetic, CurveGroup, Field, FieldBytes, FieldBytesSize, Generate, Group,
    PrimeField, ProjectivePoint, PublicKey, Scalar, SecretKey,
};

use rand_core::CryptoRng;

use sec1::point::ModulusSize;

use crate::error::{CryptoError, CryptoErrorCode};
use crate::utils::sync::MaybeSend;
use crate::{
    CanonEcPointRef, CanonEcScalarRef, CanonPkcPublicKeyRef, CanonPkcSecretKeyRef, CanonUint320Ref,
    Crypto, CryptoSensitive, CryptoSensitiveRef, SharedRand, EC_CANON_SCALAR_LEN,
    UINT320_CANON_LEN,
};

/// A RustCrypto backend for the crypto traits
pub struct RustCrypto<'s, T> {
    /// A shared cryptographic random number generator
    rng: SharedRand<T>,
    /// The singleton secret key to be returned by `Crypto::singleton_singing_secret_key`
    singleton_secret_key: CanonPkcSecretKeyRef<'s>,
}

impl<'s, T> RustCrypto<'s, T> {
    /// Create a new RustCrypto backend
    ///
    /// # Arguments
    /// - `rng` - A cryptographic random number generator
    /// - `singleton_secret_key` - A singleton secret key to be returned by `Crypto::singleton_singing_secret_key`
    ///   The primary use-case for this secret key is to be used as the secret key for the Device Attestation credentials
    pub const fn new(rng: T, singleton_secret_key: CanonPkcSecretKeyRef<'s>) -> Self {
        Self {
            rng: SharedRand::new(rng),
            singleton_secret_key,
        }
    }
}

impl<T> Crypto for RustCrypto<'_, T>
where
    T: CryptoRng + MaybeSend,
{
    type Rand<'a>
        = &'a SharedRand<T>
    where
        Self: 'a;

    type WeakRand<'a>
        = &'a SharedRand<T>
    where
        Self: 'a;

    type Hash<'a>
        = Digest<{ crate::HASH_LEN }, sha2::Sha256>
    where
        Self: 'a;

    type Hash1<'a>
        = Digest<{ crate::SHA1_HASH_LEN }, sha1::Sha1>
    where
        Self: 'a;

    type Hmac<'a>
        = Digest<{ crate::HMAC_HASH_LEN }, hmac::Hmac<sha2::Sha256>>
    where
        Self: 'a;

    type Kdf<'a>
        = HkdfSha256
    where
        Self: 'a;

    type PbKdf<'a>
        = Pbkdf2<hmac::Hmac<sha2::Sha256>>
    where
        Self: 'a;

    type Aead<'a>
        = AeadCcm<
        { crate::AEAD_CANON_KEY_LEN },
        { crate::AEAD_NONCE_LEN },
        { crate::AEAD_TAG_LEN },
        aes::Aes128,
        ccm::consts::U16,
        ccm::consts::U13,
    >
    where
        Self: 'a;

    type PublicKey<'a>
        = ECPublicKey<
        { crate::PKC_CANON_PUBLIC_KEY_LEN },
        { crate::PKC_SIGNATURE_LEN },
        p256::NistP256,
    >
    where
        Self: 'a;

    type SigningSecretKey<'a>
        = ECSecretKey<
        { crate::PKC_CANON_SECRET_KEY_LEN },
        { crate::PKC_CANON_PUBLIC_KEY_LEN },
        { crate::PKC_SIGNATURE_LEN },
        { crate::PKC_SHARED_SECRET_LEN },
        p256::NistP256,
    >
    where
        Self: 'a;

    type SecretKey<'a>
        = ECSecretKey<
        { crate::PKC_CANON_SECRET_KEY_LEN },
        { crate::PKC_CANON_PUBLIC_KEY_LEN },
        { crate::PKC_SIGNATURE_LEN },
        { crate::PKC_SHARED_SECRET_LEN },
        p256::NistP256,
    >
    where
        Self: 'a;

    type EcScalar<'a>
        = ECScalar<{ crate::EC_CANON_SCALAR_LEN }, p256::NistP256>
    where
        Self: 'a;

    type EcPoint<'a>
        = ECPoint<{ crate::EC_CANON_POINT_LEN }, { crate::EC_CANON_SCALAR_LEN }, p256::NistP256>
    where
        Self: 'a;

    fn rand(&self) -> Result<Self::Rand<'_>, CryptoError> {
        Ok(&self.rng)
    }

    fn weak_rand(&self) -> Result<Self::WeakRand<'_>, CryptoError> {
        Ok(&self.rng)
    }

    fn hash(&self) -> Result<Self::Hash<'_>, CryptoError> {
        Ok(unsafe { Digest::new(sha2::Sha256::new()) })
    }

    fn hash1(&self) -> Result<Self::Hash1<'_>, CryptoError> {
        Ok(unsafe { Digest::new(sha1::Sha1::new()) })
    }

    fn hmac<const KEY_LEN: usize>(
        &self,
        key: CryptoSensitiveRef<'_, KEY_LEN>,
    ) -> Result<Self::Hmac<'_>, CryptoError> {
        use hmac::KeyInit;

        Ok(unsafe {
            Digest::new(unwrap!(
                hmac::Hmac::<sha2::Sha256>::new_from_slice(key.access()),
                "Invalid HMAC key"
            ))
        })
    }

    fn kdf(&self) -> Result<Self::Kdf<'_>, CryptoError> {
        Ok(HkdfSha256(()))
    }

    fn pbkdf(&self) -> Result<Self::PbKdf<'_>, CryptoError> {
        Ok(Pbkdf2::new())
    }

    fn aead(&self) -> Result<Self::Aead<'_>, CryptoError> {
        Ok(unsafe { AeadCcm::new() })
    }

    fn pub_key(
        &self,
        pub_key: CanonPkcPublicKeyRef<'_>,
    ) -> Result<Self::PublicKey<'_>, CryptoError> {
        unsafe { ECPublicKey::new(pub_key) }
    }

    fn secret_key(
        &self,
        secret_key: CanonPkcSecretKeyRef<'_>,
    ) -> Result<Self::SecretKey<'_>, CryptoError> {
        unsafe { ECSecretKey::new(secret_key) }
    }

    fn generate_secret_key(&self) -> Result<Self::SecretKey<'_>, CryptoError> {
        Ok(unsafe { ECSecretKey::new_random(&mut &self.rng) })
    }

    fn singleton_singing_secret_key(&self) -> Result<Self::SigningSecretKey<'_>, CryptoError> {
        unsafe { ECSecretKey::new(self.singleton_secret_key) }
    }

    fn ec_scalar(&self, scalar: CanonEcScalarRef<'_>) -> Result<Self::EcScalar<'_>, CryptoError> {
        unsafe { ECScalar::new(scalar) }
    }

    fn ec_scalar_mod_p(
        &self,
        uint: CanonUint320Ref<'_>,
    ) -> Result<Self::EcScalar<'_>, CryptoError> {
        // TODO: Un-hardcode for other curves
        const NISTP256R1_MODULUS: crypto_bigint::U320 = crypto_bigint::U320::from_be_slice(&[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad,
            0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
        ]);

        let scalar =
            crypto_bigint::U320::from_be_slice(uint.access()).rem(
                &NonZero::<crypto_bigint::U320>::new_unwrap(NISTP256R1_MODULUS),
            );

        self.ec_scalar(CanonEcScalarRef::new_from_slice(
            &scalar.to_be_bytes()[UINT320_CANON_LEN - EC_CANON_SCALAR_LEN..],
        ))
    }

    fn generate_ec_scalar(&self) -> Result<Self::EcScalar<'_>, CryptoError> {
        Ok(unsafe { ECScalar::new_random(&mut &self.rng) })
    }

    fn ec_point(&self, point: CanonEcPointRef<'_>) -> Result<Self::EcPoint<'_>, CryptoError> {
        unsafe { ECPoint::new(point) }
    }

    fn ec_generator_point(&self) -> Result<Self::EcPoint<'_>, CryptoError> {
        Ok(unsafe { ECPoint::generator() })
    }
}

/// A digest implementation using RustCrypto
///
/// The implementation is parameterized with the generic RustCrypto `digest` traits, so
/// it can be used with any hasher implementing those traits (including hardware-accelerated ones).
#[derive(Clone)]
pub struct Digest<const HASH_LEN: usize, T>(T);

impl<const HASH_LEN: usize, T> Digest<HASH_LEN, T> {
    /// Create a new Digest
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that the hasher
    /// produces a hash of length `HASH_LEN`.
    unsafe fn new(hasher: T) -> Self {
        Self(hasher)
    }
}

impl<const HASH_LEN: usize, T> crate::Digest<HASH_LEN> for Digest<HASH_LEN, T>
where
    T: digest::Update + digest::FixedOutput + Clone,
{
    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        digest::Update::update(&mut self.0, data);

        Ok(())
    }

    fn finish_current(&mut self, hash: &mut CryptoSensitive<HASH_LEN>) -> Result<(), CryptoError> {
        let clone = self.clone();
        clone.finish(hash)
    }

    fn finish(self, hash: &mut CryptoSensitive<HASH_LEN>) -> Result<(), CryptoError> {
        let output = digest::FixedOutput::finalize_fixed(self.0);
        hash.access_mut().copy_from_slice(output.as_slice());

        Ok(())
    }
}

/// A HKDF implementation using SHA-256
// TODO: Generalize for more than Sha256
pub struct HkdfSha256(());

impl crate::Kdf for HkdfSha256 {
    fn expand<const IKM_LEN: usize, const KEY_LEN: usize>(
        self,
        salt: &[u8],
        ikm: CryptoSensitiveRef<'_, IKM_LEN>,
        info: &[u8],
        key: &mut CryptoSensitive<KEY_LEN>,
    ) -> Result<(), CryptoError> {
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm.access());

        // Fails only for an output longer than 255 hashes, i.e. a wrong `KEY_LEN`
        unwrap!(
            hkdf.expand(info, key.access_mut()).ok(),
            "HKDF output too long"
        );

        Ok(())
    }
}

/// A PBKDF2 implementation using RustCrypto
///
/// The implementation is parameterized with the generic RustCrypto `digest` traits, so
/// it can be used with any hasher implementing those traits (including hardware-accelerated ones).
pub struct Pbkdf2<T>(PhantomData<T>);

impl<T> Pbkdf2<T> {
    /// Create a new PBKDF2 instance
    fn new() -> Self {
        Self(PhantomData)
    }
}

impl<T> crate::PbKdf for Pbkdf2<T>
where
    T: digest::KeyInit + digest::Update + digest::FixedOutput + Clone + Sync,
{
    fn derive<const PASS_LEN: usize, const KEY_LEN: usize>(
        self,
        pass: CryptoSensitiveRef<'_, PASS_LEN>,
        iter: usize,
        salt: &[u8],
        key: &mut CryptoSensitive<KEY_LEN>,
    ) -> Result<(), CryptoError> {
        // Fails only for a key that the HMAC does not accept, and HMAC accepts any
        unwrap!(
            pbkdf2::pbkdf2::<T>(pass.access(), salt, iter as u32, key.access_mut()).ok(),
            "PBKDF2 failed"
        );

        Ok(())
    }
}

/// An AEAD-CCM implementation using RustCrypto
///
/// The implementation is parameterized with the generic RustCrypto `cipher` traits, so
/// it can be used with any cipher implementing those traits (including hardware-accelerated ones).
pub struct AeadCcm<const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize, C, M, N>(
    PhantomData<(C, M, N)>,
);

impl<const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize, C, M, N>
    AeadCcm<KEY_LEN, NONCE_LEN, TAG_LEN, C, M, N>
{
    /// Create a new AEAD-CCM instance
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that the
    /// generic parameters C, M, and N correspond to the KEY_LEN, NONCE_LEN,
    /// and TAG_LEN const generics.
    const unsafe fn new() -> Self {
        Self(PhantomData)
    }
}

impl<const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize, C, M, N>
    crate::Aead<KEY_LEN, NONCE_LEN> for AeadCcm<KEY_LEN, NONCE_LEN, TAG_LEN, C, M, N>
where
    C: cipher::BlockSizeUser<BlockSize = ccm::consts::U16 /* TODO */>
        + cipher::BlockCipherEncrypt
        + cipher::KeyInit,
    M: ArraySize + TagSize,
    N: ArraySize + NonceSize,
{
    fn encrypt_in_place<'a>(
        &mut self,
        key: CryptoSensitiveRef<'_, KEY_LEN>,
        nonce: CryptoSensitiveRef<'_, NONCE_LEN>,
        aad: &[u8],
        data: &'a mut [u8],
        data_len: usize,
    ) -> Result<&'a [u8], CryptoError> {
        use ccm::{AeadInOut, KeyInit};

        super::ccm::check_encrypt_len(data.len(), data_len, NONCE_LEN, TAG_LEN)?;

        // The lengths match, as `new` requires
        let cipher = unwrap!(Ccm::<C, M, N>::new_from_slice(key.access()).ok());
        let nonce: &ccm::aead::Nonce<Ccm<C, M, N>> =
            unwrap!(nonce.access().as_slice().try_into().ok());

        let mut buffer = SliceBuffer::new(data, data_len);
        cipher
            .encrypt_in_place(nonce, aad, &mut buffer)
            .map_err(|_| CryptoErrorCode::BufferTooSmall)?;

        let len = buffer.len();

        Ok(&data[..len])
    }

    fn decrypt_in_place<'a>(
        &mut self,
        key: CryptoSensitiveRef<'_, KEY_LEN>,
        nonce: CryptoSensitiveRef<'_, NONCE_LEN>,
        aad: &[u8],
        data: &'a mut [u8],
    ) -> Result<&'a [u8], CryptoError> {
        use ccm::{AeadInOut, KeyInit};

        super::ccm::check_decrypt_len(data.len(), NONCE_LEN, TAG_LEN)?;

        // The lengths match, as `new` requires
        let cipher = unwrap!(Ccm::<C, M, N>::new_from_slice(key.access()).ok());
        let nonce: &ccm::aead::Nonce<Ccm<C, M, N>> =
            unwrap!(nonce.access().as_slice().try_into().ok());

        let mut buffer = SliceBuffer::new(data, data.len());
        cipher
            .decrypt_in_place(nonce, aad, &mut buffer)
            // A bad tag
            .map_err(|_| CryptoErrorCode::InvalidInput)?;

        let len = buffer.len();

        Ok(&data[..len])
    }
}

/// An elliptic-curve based public key implementation using RustCrypto
///
/// The implementation is parameterized with the generic RustCrypto `elliptic_curve` traits, so
/// it can be used with any curve implementing those traits (including hardware-accelerated ones).
pub struct ECPublicKey<const KEY_LEN: usize, const SIGNATURE_LEN: usize, C: CurveArithmetic>(
    PublicKey<C>,
);

impl<const KEY_LEN: usize, const SIGNATURE_LEN: usize, C> ECPublicKey<KEY_LEN, SIGNATURE_LEN, C>
where
    C: CurveArithmetic + EcdsaCurve + DigestAlgorithm,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    /// Create a new EC public key from its canonical representation
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that
    /// the curve `C` corresponds to the `KEY_LEN` and `SIGNATURE_LEN` const generics.
    unsafe fn new(pub_key: CryptoSensitiveRef<'_, KEY_LEN>) -> Result<Self, CryptoError> {
        let encoded_point = Sec1Point::<C>::from_bytes(pub_key.access()).map_err(|_| {
            debug!("PublicKey creation failed - invalid key format");

            CryptoErrorCode::InvalidInput
        })?;

        PublicKey::<C>::from_sec1_point(&encoded_point)
            .into_option()
            .map(Self)
            .ok_or_else(|| {
                debug!("PublicKey creation failed - invalid key format");

                CryptoErrorCode::InvalidInput.into()
            })
    }
}

impl<const KEY_LEN: usize, const SIGNATURE_LEN: usize, C>
    crate::PublicKey<'_, KEY_LEN, SIGNATURE_LEN> for ECPublicKey<KEY_LEN, SIGNATURE_LEN, C>
where
    C: CurveArithmetic + EcdsaCurve + DigestAlgorithm,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn verify(
        &self,
        data: &[u8],
        signature: CryptoSensitiveRef<'_, SIGNATURE_LEN>,
    ) -> Result<bool, CryptoError> {
        let verifying_key = VerifyingKey::<C>::from_affine(*self.0.as_affine()).map_err(|_| {
            debug!("VerifyingKey creation failed - invalid key format");

            CryptoErrorCode::InvalidInput
        })?;

        let signature = Signature::<C>::from_slice(signature.access()).map_err(|_| {
            debug!("Signature creation failed - invalid format");

            CryptoErrorCode::InvalidInput
        })?;

        Ok(ecdsa::signature::Verifier::verify(&verifying_key, data, &signature).is_ok())
    }

    fn write_canon(&self, key: &mut CryptoSensitive<KEY_LEN>) -> Result<(), CryptoError> {
        let point = self.0.as_affine().to_sec1_point(false);
        let slice = point.as_bytes();

        assert_eq!(slice.len(), KEY_LEN);
        key.access_mut().copy_from_slice(slice);

        Ok(())
    }
}

/// An elliptic-curve based secret key implementation using RustCrypto
///
/// The implementation is parameterized with the generic RustCrypto `elliptic_curve` traits, so
/// it can be used with any curve implementing those traits (including hardware-accelerated ones).
pub struct ECSecretKey<
    const KEY_LEN: usize,
    const PUB_KEY_LEN: usize,
    const SIGNATURE_LEN: usize,
    const SHARED_SECRET_LEN: usize,
    C: CurveArithmetic,
>(SecretKey<C>);

impl<
        const KEY_LEN: usize,
        const PUB_KEY_LEN: usize,
        const SIGNATURE_LEN: usize,
        const SHARED_SECRET_LEN: usize,
        C,
    > ECSecretKey<KEY_LEN, PUB_KEY_LEN, SIGNATURE_LEN, SHARED_SECRET_LEN, C>
where
    C: CurveArithmetic + EcdsaCurve + DigestAlgorithm,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    FieldBytesSize<C>: ModulusSize,
    der::MaxSize<C>: ArraySize,
    <FieldBytesSize<C> as Add>::Output: Add<der::MaxOverhead> + ArraySize,
{
    /// Create a new EC secret key from its canonical representation
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that
    /// the curve `C` corresponds to the `KEY_LEN`, `PUB_KEY_LEN`,
    /// `SIGNATURE_LEN`, and `SHARED_SECRET_LEN` const generics.
    unsafe fn new(secret_key: CryptoSensitiveRef<'_, KEY_LEN>) -> Result<Self, CryptoError> {
        SecretKey::<C>::from_slice(secret_key.access())
            .map(Self)
            .map_err(|_| {
                debug!("SecretKey creation failed - invalid key format");

                CryptoErrorCode::InvalidInput.into()
            })
    }

    /// Create a new random EC secret key
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that
    /// the curve `C` corresponds to the `KEY_LEN`, `PUB_KEY_LEN`,
    /// `SIGNATURE_LEN`, and `SHARED_SECRET_LEN` const generics.
    unsafe fn new_random<R: CryptoRng>(rng: &mut R) -> Self {
        Self(SecretKey::<C>::generate_from_rng(rng))
    }
}

impl<
        'a,
        const KEY_LEN: usize,
        const PUB_KEY_LEN: usize,
        const SIGNATURE_LEN: usize,
        const SHARED_SECRET_LEN: usize,
        C,
    > crate::SigningSecretKey<'a, PUB_KEY_LEN, SIGNATURE_LEN>
    for ECSecretKey<KEY_LEN, PUB_KEY_LEN, SIGNATURE_LEN, SHARED_SECRET_LEN, C>
where
    C: CurveArithmetic + EcdsaCurve + DigestAlgorithm,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    FieldBytesSize<C>: ModulusSize,
    der::MaxSize<C>: ArraySize,
    <FieldBytesSize<C> as Add>::Output: Add<der::MaxOverhead> + ArraySize,
{
    type PublicKey<'s>
        = ECPublicKey<PUB_KEY_LEN, SIGNATURE_LEN, C>
    where
        Self: 's;

    fn pub_key(&self) -> Result<Self::PublicKey<'a>, CryptoError> {
        Ok(ECPublicKey(self.0.public_key()))
    }

    fn sign(
        &self,
        data: &[u8],
        signature: &mut CryptoSensitive<SIGNATURE_LEN>,
    ) -> Result<(), CryptoError> {
        use ecdsa::signature::Signer;

        let signing_key = SigningKey::<C>::from(&self.0);
        let sign: Signature<C> = signing_key.sign(data);
        let sign_bytes = sign.to_bytes();

        assert_eq!(sign_bytes.len(), SIGNATURE_LEN);
        signature.access_mut().copy_from_slice(&sign_bytes);

        Ok(())
    }
}

impl<
        'a,
        const KEY_LEN: usize,
        const PUB_KEY_LEN: usize,
        const SIGNATURE_LEN: usize,
        const SHARED_SECRET_LEN: usize,
        C,
    > crate::SecretKey<'a, KEY_LEN, PUB_KEY_LEN, SIGNATURE_LEN, SHARED_SECRET_LEN>
    for ECSecretKey<KEY_LEN, PUB_KEY_LEN, SIGNATURE_LEN, SHARED_SECRET_LEN, C>
where
    C: CurveArithmetic + EcdsaCurve + DigestAlgorithm,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
    der::MaxSize<C>: ArraySize,
    <FieldBytesSize<C> as Add>::Output: Add<der::MaxOverhead> + ArraySize,
{
    fn derive_shared_secret(
        &self,
        peer_pub_key: &Self::PublicKey<'_>,
        shared_secret: &mut CryptoSensitive<SHARED_SECRET_LEN>,
    ) -> Result<(), CryptoError> {
        let secret = elliptic_curve::ecdh::diffie_hellman(
            self.0.to_nonzero_scalar(),
            peer_pub_key.0.as_affine(),
        );

        let bytes = secret.raw_secret_bytes();
        let slice = bytes.as_slice();

        assert_eq!(slice.len(), crate::PKC_SHARED_SECRET_LEN);
        shared_secret.access_mut().copy_from_slice(slice);

        Ok(())
    }

    fn write_canon(&self, key: &mut CryptoSensitive<KEY_LEN>) -> Result<(), CryptoError> {
        let bytes = self.0.to_bytes();
        let slice = bytes.as_slice();

        assert_eq!(slice.len(), KEY_LEN);
        key.access_mut().copy_from_slice(slice);

        Ok(())
    }
}

/// An elliptic-curve based scalar implementation using RustCrypto
///
/// The implementation is parameterized with the generic RustCrypto `elliptic_curve` traits, so
/// it can be used with any curve implementing those traits (including hardware-accelerated ones).
pub struct ECScalar<const LEN: usize, C: CurveArithmetic>(Scalar<C>);

impl<const LEN: usize, C> ECScalar<LEN, C>
where
    C: CurveArithmetic,
    Scalar<C>: PrimeField + Mul<Output = C::Scalar> + Clone,
{
    /// Create a new EC scalar from its canonical representation
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that
    /// the curve `C` corresponds to the `LEN` const generic (i.e. its scalar length in SEC-1 representation is exactly `LEN` bytes).
    unsafe fn new(scalar: CryptoSensitiveRef<'_, LEN>) -> Result<Self, CryptoError> {
        let repr = FieldBytes::<C>::try_from(scalar.access().as_slice()).map_err(|_| {
            debug!("EC Scalar creation failed - invalid format");
            CryptoErrorCode::InvalidInput
        })?;

        Scalar::<C>::from_repr(repr)
            .into_option()
            .map(Self)
            .ok_or_else(|| {
                debug!("EC Scalar creation failed - invalid format");

                CryptoErrorCode::InvalidInput.into()
            })
    }

    /// Create a new random EC scalar
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that
    /// the curve `C` corresponds to the `LEN` const generic (i.e. its scalar length in SEC-1 representation is exactly `LEN` bytes).
    unsafe fn new_random<R: CryptoRng>(rng: &mut R) -> Self {
        Self(Scalar::<C>::random(rng))
    }
}

impl<'a, const LEN: usize, C> crate::EcScalar<'a, LEN> for ECScalar<LEN, C>
where
    C: CurveArithmetic,
    Scalar<C>: Mul<Output = C::Scalar> + Clone,
{
    fn mul(&self, other: &Self) -> Result<Self, CryptoError> {
        Ok(Self(self.0.mul(other.0)))
    }

    fn write_canon(&self, scalar: &mut CryptoSensitive<LEN>) -> Result<(), CryptoError> {
        scalar
            .access_mut()
            .copy_from_slice(self.0.to_repr().as_slice());

        Ok(())
    }
}

/// An elliptic-curve based point implementation using RustCrypto
///
/// The implementation is parameterized with the generic RustCrypto `elliptic_curve` traits, so
/// it can be used with any curve implementing those traits (including hardware-accelerated ones).
pub struct ECPoint<const LEN: usize, const SCALAR_LEN: usize, C: CurveArithmetic>(
    ProjectivePoint<C>,
);

impl<const LEN: usize, const SCALAR_LEN: usize, C> ECPoint<LEN, SCALAR_LEN, C>
where
    C: CurveArithmetic,
    FieldBytesSize<C>: ModulusSize,
    Scalar<C>: Mul<Output = C::Scalar> + Clone,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    ProjectivePoint<C>: Neg<Output = C::ProjectivePoint>
        + Mul<C::Scalar, Output = C::ProjectivePoint>
        + Add<Output = C::ProjectivePoint>
        + Clone,
{
    /// Create a new EC point from its canonical representation
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that
    /// the curve `C` corresponds to the `LEN` and `SCALAR_LEN` const generics.
    /// I.e. the point length in SEC-1 representation is exactly `LEN` bytes,
    /// and the scalar length in SEC-1 representation is exactly `SCALAR_LEN` bytes.
    unsafe fn new(point: CryptoSensitiveRef<'_, LEN>) -> Result<Self, CryptoError> {
        let affine_point = AffinePoint::<C>::from_sec1_point(
            &Sec1Point::<C>::from_bytes(point.access()).map_err(|_| {
                debug!("EC Point creation failed - invalid format");

                CryptoErrorCode::InvalidInput
            })?,
        )
        .into_option()
        .ok_or_else(|| {
            debug!("EC Point creation failed - invalid format");

            CryptoErrorCode::InvalidInput
        })?;

        Ok(Self(affine_point.into()))
    }

    /// Create the EC generator point
    ///
    /// # Safety
    /// This function is unsafe because the caller must ensure that
    /// the curve `C` corresponds to the `LEN` and `SCALAR_LEN` const generics.
    /// I.e. the point length in SEC-1 representation is exactly `LEN` bytes,
    /// and the scalar length in SEC-1 representation is exactly `SCALAR_LEN` bytes.
    unsafe fn generator() -> Self {
        Self(ProjectivePoint::<C>::generator())
    }
}

impl<'a, const LEN: usize, const SCALAR_LEN: usize, C> crate::EcPoint<'a, LEN, SCALAR_LEN>
    for ECPoint<LEN, SCALAR_LEN, C>
where
    C: CurveArithmetic,
    FieldBytesSize<C>: ModulusSize,
    Scalar<C>: Mul<Output = C::Scalar> + Clone,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    ProjectivePoint<C>: Neg<Output = C::ProjectivePoint>
        + Mul<C::Scalar, Output = C::ProjectivePoint>
        + Add<Output = C::ProjectivePoint>
        + Clone,
{
    type Scalar<'s> = ECScalar<SCALAR_LEN, C>;

    fn is_valid_pubkey(&self) -> Result<bool, CryptoError> {
        // The point was produced by `ECPoint::new` via
        // `AffinePoint::from_encoded_point`, which already rejects points that
        // are not on the curve (and out-of-range coordinates). The only
        // remaining RFC-9383 check is that it is not the identity element.
        use elliptic_curve::group::Group;

        Ok(!bool::from(self.0.is_identity()))
    }

    fn neg(&self) -> Result<Self, CryptoError> {
        Ok(Self(self.0.neg()))
    }

    fn mul(&self, scalar: &Self::Scalar<'a>) -> Result<Self, CryptoError> {
        Ok(Self(self.0.mul(scalar.0)))
    }

    fn add_mul(
        &self,
        s1: &Self::Scalar<'a>,
        p2: &Self,
        s2: &Self::Scalar<'a>,
    ) -> Result<Self, CryptoError> {
        let a = self.0.mul(s1.0);
        let b = p2.0.mul(s2.0);
        Ok(Self(a.add(b)))
    }

    fn write_canon(&self, point: &mut CryptoSensitive<LEN>) -> Result<(), CryptoError> {
        let encoded_point = self.0.to_affine().to_sec1_point(false);
        let slice = encoded_point.as_bytes();

        // Only the point at infinity is shorter, and it has no canonical form
        if slice.len() != LEN {
            Err(CryptoErrorCode::InvalidInput)?;
        }

        point.access_mut().copy_from_slice(slice);

        Ok(())
    }
}

/// A helper buffer for the AEAD cipher implementing the `ccm::aead::Buffer` trait
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct SliceBuffer<'a> {
    slice: &'a mut [u8],
    len: usize,
}

impl<'a> SliceBuffer<'a> {
    const fn new(slice: &'a mut [u8], len: usize) -> Self {
        Self { slice, len }
    }

    fn len(&self) -> usize {
        self.len
    }
}

impl AsMut<[u8]> for SliceBuffer<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.slice[..self.len]
    }
}

impl AsRef<[u8]> for SliceBuffer<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.slice[..self.len]
    }
}

impl ccm::aead::Buffer for SliceBuffer<'_> {
    fn extend_from_slice(&mut self, slice: &[u8]) -> ccm::aead::Result<()> {
        if self.len + slice.len() > self.slice.len() {
            error!("Buffer overflow");
            return Err(ccm::aead::Error);
        }

        self.slice[self.len..][..slice.len()].copy_from_slice(slice);
        self.len += slice.len();

        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.len = len;
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::{Crypto, SigningSecretKey, WeakTestOnlyRand, CSR_MAX_LEN, TEST_DAC_PRIVKEY};

    use super::RustCrypto;

    /// The CSR of the test DAC key, as the `x509-cert` encoder produced it.
    ///
    /// The signature is deterministic (RFC 6979), so the whole CSR is.
    const TEST_DAC_CSR: &str = "3081c83070020100300e310c300a060355040a0c0343535230593013\
        06072a8648ce3d020106082a8648ce3d03010703420004463ac69342910a0e5588fc6ff56bb63e62eccecb\
        148f7d4eb03ee552601415767d16a5c663f793e49123260b8297a7cd7e7cfc7b316b39d98e90d293777\
        38e82a000300a06082a8648ce3d0403020348003045022100c14924f808d5a6ddd755e5f7b2312604845\
        0220c7ae6abcd899669bd9df4c927022037bcc4fe88d187568831c976ece5020d0f44e0001cf12fd54c8f\
        81f1cbde94bf";

    #[test]
    fn csr_is_unchanged() {
        let crypto = RustCrypto::new(WeakTestOnlyRand::new_default(), TEST_DAC_PRIVKEY);
        let key = unwrap!(crypto.secret_key(TEST_DAC_PRIVKEY));

        let mut buf = [0u8; 256];
        let csr = unwrap!(key.csr(&mut buf));

        let hex: std::string::String = csr.iter().map(|b| std::format!("{b:02x}")).collect();
        assert_eq!(hex, TEST_DAC_CSR);

        // The buffer must fit the longest CSR, even though this one is shorter
        assert!(csr.len() < CSR_MAX_LEN);
        let mut buf = [0u8; CSR_MAX_LEN];
        assert_eq!(unwrap!(key.csr(&mut buf)), csr);

        let mut buf = std::vec![0u8; csr.len()];
        assert!(key.csr(&mut buf).is_err());
    }
}
