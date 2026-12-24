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

//! Issuing NOCs under CA certs with and without a fabric ID in their subject.
//!
//! The fabric ID is optional in the subject of an RCAC and of an ICAC (Matter Core
//! spec, "Matter DN Encoding Rules"), and matter.js leaves it out of its RCACs. The
//! issuer of a cert has to equal the subject of the cert that signs it (RFC 5280
//! 6.1.3), which `CertRef::verify_chain_start` does not check but the C++ SDK does.

use rs_matter::cert::gen::{CertGenerator, CertType, IssuerDN, SubjectDN, VALID_FOREVER};
use rs_matter::cert::{CertRef, MAX_CERT_TLV_AND_ASN1_LEN};
use rs_matter::crypto::{
    test_only_crypto, CanonAeadKey, CanonPkcPublicKey, CanonPkcSecretKey, Crypto, PublicKey,
    SecretKey, SigningSecretKey, AEAD_CANON_KEY_LEN,
};
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::onboard::cac::IcacGenerator;
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::tlv::TLVElement;
use rs_matter::utils::epoch::UtcTime;
use rs_matter::Matter;

const FABRIC_ID: u64 = 0xABCD_EF12_3456;
const CTL_NODE_ID: u64 = 1;
const DEV_NODE_ID: u64 = 2;

const ISSUER_TAG: u8 = 3;
const SUBJECT_TAG: u8 = 6;

/// A key and the cert for it.
struct Ca {
    key: CanonPkcSecretKey,
    cert: Vec<u8>,
}

/// Sign a cert with `signer`, or a self-signed one if there is no signer.
fn sign<C: Crypto>(
    crypto: &C,
    cert_type: CertType,
    subject: SubjectDN<'_>,
    signer: Option<(&Ca, IssuerDN)>,
) -> Ca {
    let secret_key = crypto.generate_secret_key().unwrap();
    let mut key = CanonPkcSecretKey::new();
    secret_key.write_canon(&mut key).unwrap();
    let mut pub_key = CanonPkcPublicKey::new();
    secret_key
        .pub_key()
        .unwrap()
        .write_canon(&mut pub_key)
        .unwrap();

    let mut buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut generator = CertGenerator::new(&mut buf);

    let len = if let Some((ca, issuer)) = signer {
        let ca_cert = CertRef::new(TLVElement::new(&ca.cert));

        generator.generate(
            crypto,
            cert_type,
            &[1],
            VALID_FOREVER,
            subject,
            issuer,
            pub_key.reference(),
            Some(ca_cert.pubkey().unwrap().try_into().unwrap()),
            &crypto.secret_key(ca.key.reference()).unwrap(),
        )
    } else {
        let issuer = IssuerDN {
            ca_id: None,
            fabric_id: None,
            is_rcac: false,
        };

        generator.generate(
            crypto,
            cert_type,
            &[1],
            VALID_FOREVER,
            subject,
            issuer,
            pub_key.reference(),
            None,
            &secret_key,
        )
    }
    .unwrap();

    Ca {
        key,
        cert: buf[..len].to_vec(),
    }
}

fn ca_subject(ca_id: u64, fabric_id: Option<u64>) -> SubjectDN<'static> {
    SubjectDN {
        node_id: None,
        fabric_id,
        cat_ids: &[],
        ca_id: Some(ca_id),
    }
}

fn rcac<C: Crypto>(crypto: &C, fabric_id: Option<u64>) -> Ca {
    sign(crypto, CertType::Rcac, ca_subject(10, fabric_id), None)
}

fn icac<C: Crypto>(
    crypto: &C,
    rcac: &Ca,
    rcac_fabric_id: Option<u64>,
    fabric_id: Option<u64>,
) -> Ca {
    let issuer = IssuerDN {
        ca_id: Some(10),
        fabric_id: rcac_fabric_id,
        is_rcac: true,
    };

    sign(
        crypto,
        CertType::Icac,
        ca_subject(20, fabric_id),
        Some((rcac, issuer)),
    )
}

/// The encoded attributes of the issuer or the subject of a cert.
fn dn(cert: &[u8], tag: u8) -> Vec<u8> {
    let cert = TLVElement::new(cert);
    let dn = cert.structure().unwrap().ctx(tag).unwrap();

    dn.raw_value().unwrap().to_vec()
}

fn assert_issued_by(cert: &[u8], ca: &Ca) {
    assert_eq!(dn(cert, ISSUER_TAG), dn(&ca.cert, SUBJECT_TAG));
}

/// Put a fabric with the given CA certs in the fabric table, issue a NOC for another node
/// with [`NocGenerator::new`], and check it against the chain.
fn issue_and_check(rcac: &Ca, icac: Option<&Ca>) {
    let crypto = test_only_crypto();
    let signer = icac.unwrap_or(rcac);
    let icac_cert = icac.map_or(&[][..], |icac| &icac.cert);

    // The NOC of the controller itself, which came with the certs
    let ctl = sign(
        &crypto,
        CertType::Noc,
        SubjectDN {
            node_id: Some(CTL_NODE_ID),
            fabric_id: Some(FABRIC_ID),
            cat_ids: &[],
            ca_id: None,
        },
        Some((
            signer,
            IssuerDN {
                ca_id: Some(if icac.is_some() { 20 } else { 10 }),
                fabric_id: CertRef::new(TLVElement::new(&signer.cert))
                    .get_fabric_id()
                    .ok(),
                is_rcac: icac.is_none(),
            },
        )),
    );

    let mut ipk = CanonAeadKey::new();
    ipk.load_from_array(&[1; AEAD_CANON_KEY_LEN]);

    let matter = Matter::new(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
    let fab_idx = matter.with_state(|state| {
        state
            .fabrics
            .add(
                &crypto,
                ctl.key.reference(),
                &rcac.cert,
                &ctl.cert,
                icac_cert,
                Some(ipk.reference()),
                0xFFF1,
                CTL_NODE_ID,
            )
            .unwrap()
            .fab_idx()
    });

    let device_key = crypto.generate_secret_key().unwrap();
    let mut csr_buf = [0; 256];
    let csr = device_key.csr(&mut csr_buf).unwrap();

    let mut buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut generator =
        NocGenerator::new(&matter, signer.key.reference(), fab_idx, &mut buf).unwrap();
    assert_eq!(generator.fabric_id(), FABRIC_ID);

    let noc = generator
        .generate(&crypto, csr, DEV_NODE_ID, &[], VALID_FOREVER)
        .unwrap();

    assert_issued_by(noc, signer);

    let noc = CertRef::new(TLVElement::new(noc));
    assert_eq!(noc.get_fabric_id().unwrap(), FABRIC_ID);
    assert_eq!(noc.get_node_id().unwrap(), DEV_NODE_ID);

    let rcac = CertRef::new(TLVElement::new(&rcac.cert));
    let icac = icac.map(|icac| CertRef::new(TLVElement::new(&icac.cert)));

    let mut buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut verifier = noc.verify_chain_start(&crypto, UtcTime::LastKnown(0));
    if let Some(icac) = &icac {
        verifier = verifier.add_cert(icac, &mut buf).unwrap();
    }
    verifier
        .add_cert(&rcac, &mut buf)
        .unwrap()
        .finalise(&mut buf)
        .unwrap();
}

#[test]
fn noc_issued_by_rcac() {
    let crypto = test_only_crypto();

    for fabric_id in [None, Some(FABRIC_ID)] {
        issue_and_check(&rcac(&crypto, fabric_id), None);
    }
}

#[test]
fn noc_issued_by_icac() {
    let crypto = test_only_crypto();

    for rcac_fabric_id in [None, Some(FABRIC_ID)] {
        for icac_fabric_id in [None, Some(FABRIC_ID)] {
            let rcac = rcac(&crypto, rcac_fabric_id);
            let icac = icac(&crypto, &rcac, rcac_fabric_id, icac_fabric_id);

            issue_and_check(&rcac, Some(&icac));
        }
    }
}

#[test]
fn icac_mirrors_rcac() {
    let crypto = test_only_crypto();

    for fabric_id in [None, Some(FABRIC_ID)] {
        let rcac = rcac(&crypto, fabric_id);

        let mut buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let mut generator = IcacGenerator::new(&mut buf);
        let (_, icac) = generator
            .generate(&crypto, rcac.key.reference(), &rcac.cert, VALID_FOREVER)
            .unwrap();

        assert_issued_by(icac, &rcac);
        assert_eq!(
            CertRef::new(TLVElement::new(icac)).get_fabric_id().ok(),
            fabric_id
        );
    }
}

/// Without a fabric, the ID has to come from one of the CA certs, and they have to agree.
#[test]
fn create_needs_one_fabric_id() {
    let crypto = test_only_crypto();

    for (rcac_id, icac_id, expected) in [
        (None, None, None),
        (Some(5), None, Some(5)),
        (None, Some(5), Some(5)),
        (Some(5), Some(5), Some(5)),
        (Some(5), Some(6), None),
    ] {
        let rcac = rcac(&crypto, rcac_id);
        let icac = icac(&crypto, &rcac, rcac_id, icac_id);

        let mut buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let generator =
            NocGenerator::create(icac.key.reference(), &rcac.cert, &icac.cert, &mut buf);

        assert_eq!(generator.ok().map(|g| g.fabric_id()), expected);
    }
}
