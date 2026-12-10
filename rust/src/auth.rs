// signatureSchemesForCertificate / selectSignatureScheme /
// unsupportedCertificateError are server-side (client certificates) and not
// reachable from the CLI; see docs.
#![allow(dead_code)]

use rsa::RsaPublicKey;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::common::{
    EcdsaPublicKey, PublicKeyInfo, SignatureScheme, ED25519, ECDSA_WITH_P256_AND_SHA256,
    ECDSA_WITH_P384_AND_SHA384, ECDSA_WITH_P521_AND_SHA512, ECDSA_WITH_SHA1, PKCS1_WITH_SHA1,
    PKCS1_WITH_SHA256, PKCS1_WITH_SHA384, PKCS1_WITH_SHA512, PSS_WITH_SHA256, PSS_WITH_SHA384,
    PSS_WITH_SHA512, SIGNATURE_ECDSA, SIGNATURE_ED25519, SIGNATURE_PKCS1V15, SIGNATURE_RSA_PSS,
};
use crate::errors::GoError;

/// crypto.Hash subset used for signatures. `Direct` is the original directSigning
/// (Ed25519: no pre-hashing).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SigHash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Direct,
    /// crypto.MD5SHA1 (legacy TLS 1.0/1.1 RSA signatures)
    Md5Sha1,
}

impl SigHash {
    pub fn size(&self) -> usize {
        match self {
            SigHash::Sha1 => 20,
            SigHash::Sha256 => 32,
            SigHash::Sha384 => 48,
            SigHash::Sha512 => 64,
            SigHash::Direct => 0,
            // MD5 (16) + SHA1 (20)
            SigHash::Md5Sha1 => 36,
        }
    }
}

pub fn verify_handshake_signature(
    sig_type: u8,
    pubkey: &PublicKeyInfo,
    hash_func: SigHash,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), GoError> {
    match sig_type {
        SIGNATURE_ECDSA => {
            let EcdsaPublicKey { curve, point } = match pubkey {
                PublicKeyInfo::Ecdsa(k) => k,
                _ => {
                    return Err(GoError::msg(
                        "expected an ECDSA public key, got *x509.Certificate public key",
                    ))
                }
            };
            // ASN.1 SEQUENCE { r INTEGER, s INTEGER } (original: ecdsaSignature)
            let (r, s) = parse_asn1_ecdsa_sig(sig)?;
            if r.iter().all(|&b| b == 0) || s.iter().all(|&b| b == 0) {
                return Err(GoError::msg("ECDSA signature contained zero or negative values"));
            }
            let ok = match *curve {
                crate::common::CURVE_P256 => verify_ecdsa_p256(point, &r, &s, signed),
                crate::common::CURVE_P384 => verify_ecdsa_p384(point, &r, &s, signed),
                crate::common::CURVE_P521 => verify_ecdsa_p521(point, &r, &s, signed),
                _ => false,
            };
            if !ok {
                return Err(GoError::msg("ECDSA verification failure"));
            }
            Ok(())
        }
        SIGNATURE_ED25519 => {
            let pk = match pubkey {
                PublicKeyInfo::Ed25519(k) => *k,
                _ => return Err(GoError::msg("expected an Ed25519 public key, got *x509.Certificate public key")),
            };
            use ed25519_dalek::Verifier;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk)
                .map_err(|_| GoError::msg("Ed25519 verification failure"))?;
            let signature = ed25519::Signature::from_slice(sig)
                .map_err(|_| GoError::msg("Ed25519 verification failure"))?;
            vk.verify(signed, &signature)
                .map_err(|_| GoError::msg("Ed25519 verification failure"))
        }
        SIGNATURE_PKCS1V15 => {
            let rsa_pub = rsa_pub_of(pubkey)?;
            match hash_func {
                SigHash::Sha1 => verify_pkcs1v15::<Sha1>(&rsa_pub, signed, sig),
                SigHash::Sha256 => verify_pkcs1v15::<Sha256>(&rsa_pub, signed, sig),
                SigHash::Sha384 => verify_pkcs1v15::<Sha384>(&rsa_pub, signed, sig),
                SigHash::Sha512 => verify_pkcs1v15::<Sha512>(&rsa_pub, signed, sig),
                // crypto.Hash MD5SHA1: DigestInfo = legacy prefix || MD5 || SHA1
                SigHash::Md5Sha1 => verify_pkcs1v15_md5sha1(&rsa_pub, signed, sig),
                SigHash::Direct => Err(GoError::msg("crypto/rsa: verification error")),
            }
        }
        SIGNATURE_RSA_PSS => {
            let rsa_pub = rsa_pub_of(pubkey)?;
            // the original uses PSSSaltLengthEqualsHash on verification.
            match hash_func {
                SigHash::Sha256 => verify_pss::<Sha256>(&rsa_pub, signed, sig),
                SigHash::Sha384 => verify_pss::<Sha384>(&rsa_pub, signed, sig),
                SigHash::Sha512 => verify_pss::<Sha512>(&rsa_pub, signed, sig),
                _ => Err(GoError::msg("crypto/rsa: verification error")),
            }
        }
        _ => Err(GoError::msg("internal error: unknown signature type")),
    }
}

macro_rules! verify_ecdsa_curve {
    ($name:ident, $pk:ty, $curve:ty, $sig:ty, $size:expr) => {
        fn $name(point: &[u8], r: &[u8], s: &[u8], signed: &[u8]) -> bool {
            let pk = match <$pk>::from_sec1_bytes(point) {
                Ok(pk) => pk,
                Err(_) => return false,
            };
            let sig = match <$sig>::from_der(&der_two_ints(r, s)) {
                Ok(sig) => sig,
                Err(_) => return false,
            };
            // `signed` is the pre-computed digest (z); pad left to field size.
            let size: usize = $size;
            if signed.len() > size {
                return false;
            }
            let mut z = vec![0u8; size];
            z[size - signed.len()..].copy_from_slice(signed);
            let z = elliptic_curve::FieldBytes::<$curve>::from_slice(&z);
            ecdsa::hazmat::verify_prehashed(&elliptic_curve::ProjectivePoint::<$curve>::from(pk), &z, &sig).is_ok()
        }
    };
}

verify_ecdsa_curve!(verify_ecdsa_p256, p256::PublicKey, p256::NistP256, p256::ecdsa::Signature, 32);
verify_ecdsa_curve!(verify_ecdsa_p384, p384::PublicKey, p384::NistP384, p384::ecdsa::Signature, 48);
verify_ecdsa_curve!(verify_ecdsa_p521, p521::PublicKey, p521::NistP521, p521::ecdsa::Signature, 66);

fn rsa_pub_of(pubkey: &PublicKeyInfo) -> Result<RsaPublicKey, GoError> {
    match pubkey {
        PublicKeyInfo::Rsa(der) => RsaPublicKey::from_pkcs1_der(der)
            .map_err(|_| GoError::msg("crypto/rsa: verification error")),
        _ => Err(GoError::msg("expected an RSA public key, got *x509.Certificate public key")),
    }
}

// DigestInfo prefixes from the original crypto/rsa (hashPrefixes).
// DigestInfo prefixes from the original crypto/rsa (hashPrefixes).
const PREFIX_SHA1: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];
const PREFIX_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];
const PREFIX_SHA384: &[u8] = &[
    0x30, 0x41, 0x30, 0x0e, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    0x05, 0x00, 0x04, 0x30,
];
const PREFIX_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    0x05, 0x00, 0x04, 0x40,
];

fn verify_pkcs1v15<D>(pub_key: &RsaPublicKey, signed: &[u8], sig: &[u8]) -> Result<(), GoError>
where
    D: rsa::sha2::Digest + rsa::signature::digest::Update,
{
    let prefix: &[u8] = match <D as rsa::sha2::Digest>::output_size() {
        20 => PREFIX_SHA1,
        32 => PREFIX_SHA256,
        48 => PREFIX_SHA384,
        64 => PREFIX_SHA512,
        _ => return Err(GoError::msg("crypto/rsa: verification error")),
    };
    let mut d = D::new();
    rsa::signature::digest::Update::update(&mut d, signed);
    let digest = rsa::signature::digest::Digest::finalize(d);
    let mut digest_info = prefix.to_vec();
    digest_info.extend_from_slice(&digest);
    verify_pkcs1v15_digest_info(pub_key, &digest_info, sig)
}

/// rsa.VerifyPKCS1v15 with crypto.MD5SHA1: the DigestInfo prefix for the
/// combined MD5+SHA1 hash is
/// 30 20 30 0c 06 08 2a 86 48 86 f7 0d 02 05 05 00 04 10.
fn verify_pkcs1v15_md5sha1(pub_key: &RsaPublicKey, signed: &[u8], sig: &[u8]) -> Result<(), GoError> {
    let mut md5h = md5::Md5::new();
    md5::Digest::update(&mut md5h, signed);
    let mut sha1h = sha1::Sha1::new();
    sha1::Digest::update(&mut sha1h, signed);

    const MD5SHA1_PREFIX: &[u8] = &[
        0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
        0x05, 0x00, 0x04, 0x10,
    ];
    let mut digest_info = MD5SHA1_PREFIX.to_vec();
    digest_info.extend_from_slice(&md5h.finalize());
    digest_info.extend_from_slice(&sha1h.finalize());
    verify_pkcs1v15_digest_info(pub_key, &digest_info, sig)
}

/// Raw PKCS#1 v1.5 verification against a pre-built DigestInfo.
fn verify_pkcs1v15_digest_info(pub_key: &RsaPublicKey, digest_info: &[u8], sig: &[u8]) -> Result<(), GoError> {
    use rsa::BigUint;
    let s = BigUint::from_bytes_be(sig);
    if &s >= pub_key.n() {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    let m = s.modpow(pub_key.e(), pub_key.n());
    let k = pub_key.size();
    let m_bytes = m.to_bytes_be();
    if m_bytes.len() > k {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    let mut em = vec![0u8; k - m_bytes.len()];
    em.extend_from_slice(&m_bytes);
    // EM = 0x00 0x01 FF..FF 0x00 || digestInfo
    if em.len() < digest_info.len() + 11 {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    if em[0] != 0x00 || em[1] != 0x01 {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    let ps_end = em.len() - digest_info.len() - 1;
    if em[ps_end] != 0x00 {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    for &b in &em[2..ps_end] {
        if b != 0xff {
            return Err(GoError::msg("crypto/rsa: verification error"));
        }
    }
    if em[ps_end + 1..] != digest_info[..] {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    Ok(())
}

/// Manual EMSA-PSS-VERIFY (RFC 8017, Section 9.1.2) with MGF1.
/// RustCrypto's rsa::pss::VerifyingKey rejects valid the original signatures in this
/// configuration (observed on the differential vector), so the check is
/// implemented directly, matching the original rsa.VerifyPSS with
/// PSSSaltLengthEqualsHash (salt length == hash length).
#[allow(clippy::unnecessary_cast, clippy::manual_div_ceil)]
fn verify_pss<D>(pub_key: &RsaPublicKey, signed: &[u8], sig: &[u8]) -> Result<(), GoError>
where
    D: rsa::sha2::Digest + rsa::signature::digest::FixedOutputReset + Clone,
{
    let h_len = <D as rsa::sha2::Digest>::output_size();
    let salt_len = h_len; // original: PSSSaltLengthEqualsHash

    // RSA public-key operation: em = sig^e mod n
    let s = rsa::BigUint::from_bytes_be(sig);
    if &s >= pub_key.n() {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    let m = s.modpow(pub_key.e(), pub_key.n());
    let k = pub_key.size();
    let em_bytes = m.to_bytes_be();
    if em_bytes.len() > k {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    let mut em = vec![0u8; k - em_bytes.len()];
    em.extend_from_slice(&em_bytes);

    // modBits = n.bits(); emBits = modBits - 1; emLen = ceil(emBits/8)
    let mod_bits = pub_key.n().bits() as usize;
    let em_bits = mod_bits - 1;
    let em_len = (em_bits + 7) / 8; // div_ceil unavailable on our MSRV; clippy::manual_div_ceil allowed below
    let em = &em[k - em_len..];

    // Leftmost 8*emLen - emBits bits of em must be zero.
    let top_bits = 8 * em_len - em_bits;
    if em_len < h_len + salt_len + 2 {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    if top_bits > 0 && (em[0] >> (8 - top_bits)) != 0 {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }

    // Parse em: maskedDB || H || 0xbc
    if em[em_len - 1] != 0xbc {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    let db_len = em_len - h_len - 1;
    let masked_db = &em[0..db_len];
    let h = &em[db_len..db_len + h_len];

    // DB = maskedDB XOR MGF1(H, db_len); zero leftmost top_bits bits.
    let mut db = mgf1::<D>(h, db_len);
    for i in 0..db_len {
        db[i] ^= masked_db[i];
    }
    if top_bits > 0 {
        db[0] &= 0xff >> top_bits;
    }

    // DB must be PS (>= salt_len zero bytes) || 0x01 || salt.
    if db_len < salt_len {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    let salt = &db[db_len - salt_len..];
    let ps = &db[0..db_len - salt_len - 1];
    if db[db_len - salt_len - 1] != 0x01 {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    for &b in ps {
        if b != 0x00 {
            return Err(GoError::msg("crypto/rsa: verification error"));
        }
    }

    // H' = Hash(0^8 || mHash || salt); mHash = Hash(M) — `signed` is already
    // the digest of M (original passes a pre-hashed digest).
    let mut d = D::new();
    rsa::signature::digest::Update::update(&mut d, &[0u8; 8]);
    rsa::signature::digest::Update::update(&mut d, signed);
    rsa::signature::digest::Update::update(&mut d, salt);
    let h_prime = rsa::signature::digest::Digest::finalize(d);

    if h_prime[..] != h[..] {
        return Err(GoError::msg("crypto/rsa: verification error"));
    }
    Ok(())
}

/// MGF1 (RFC 8017, Appendix B.2.1)
fn mgf1<D>(seed: &[u8], mask_len: usize) -> Vec<u8>
where
    D: rsa::sha2::Digest + rsa::signature::digest::Update + Clone,
{
    let mut out = Vec::with_capacity(mask_len + <D as rsa::sha2::Digest>::output_size());
    let mut counter: u32 = 0;
    while out.len() < mask_len {
        let mut d = D::new();
        rsa::signature::digest::Update::update(&mut d, seed);
        rsa::signature::digest::Update::update(&mut d, &counter.to_be_bytes());
        out.extend_from_slice(&rsa::signature::digest::Digest::finalize(d));
        counter += 1;
    }
    out.truncate(mask_len);
    out
}

/// Minimal ASN.1 parse of SEQUENCE { INTEGER, INTEGER } (original: ecdsaSignature).
fn parse_asn1_ecdsa_sig(sig: &[u8]) -> Result<(Vec<u8>, Vec<u8>), GoError> {
    if sig.is_empty() || sig[0] != 0x30 {
        return Err(GoError::msg("asn1: structure error: sequence expected"));
    }
    let len = sig[1] as usize; // DER lengths > 127 not produced by TLS servers
    let body = &sig[2..2 + len.min(sig.len() - 2)];
    let mut idx = 0;
    let read_int = |body: &[u8], idx: &mut usize| -> Result<Vec<u8>, GoError> {
        if *idx >= body.len() || body[*idx] != 0x02 {
            return Err(GoError::msg("asn1: structure error: integer expected"));
        }
        let l = body[*idx + 1] as usize;
        let v = body[*idx + 2..*idx + 2 + l].to_vec();
        *idx += 2 + l;
        Ok(v)
    };
    let r = read_int(body, &mut idx)?;
    let s = read_int(body, &mut idx)?;
    Ok((r, s))
}

fn der_two_ints(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn der_int(v: &[u8]) -> Vec<u8> {
        let mut v = v.to_vec();
        while v.first() == Some(&0) {
            v.remove(0);
        }
        if v.first().is_none_or(|&b| b & 0x80 != 0) {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend_from_slice(&v);
        out
    }
    let r = der_int(r);
    let s = der_int(s);
    let mut out = vec![0x30];
    let body_len = r.len() + s.len();
    if body_len < 128 {
        out.push(body_len as u8);
    } else {
        out.push(0x81);
        out.push(body_len as u8);
    }
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    out
}

pub fn type_and_hash_from_signature_scheme(
    signature_algorithm: SignatureScheme,
) -> Result<(u8, SigHash), GoError> {
    let sig_type = match signature_algorithm {
        PKCS1_WITH_SHA1 | PKCS1_WITH_SHA256 | PKCS1_WITH_SHA384 | PKCS1_WITH_SHA512 => SIGNATURE_PKCS1V15,
        PSS_WITH_SHA256 | PSS_WITH_SHA384 | PSS_WITH_SHA512 => SIGNATURE_RSA_PSS,
        ECDSA_WITH_SHA1 | ECDSA_WITH_P256_AND_SHA256 | ECDSA_WITH_P384_AND_SHA384
        | ECDSA_WITH_P521_AND_SHA512 => SIGNATURE_ECDSA,
        ED25519 => SIGNATURE_ED25519,
        _ => return Err(unsupported_signature_algorithm_error(signature_algorithm)),
    };
    let hash = match signature_algorithm {
        PKCS1_WITH_SHA1 | ECDSA_WITH_SHA1 => SigHash::Sha1,
        PKCS1_WITH_SHA256 | PSS_WITH_SHA256 | ECDSA_WITH_P256_AND_SHA256 => SigHash::Sha256,
        PKCS1_WITH_SHA384 | PSS_WITH_SHA384 | ECDSA_WITH_P384_AND_SHA384 => SigHash::Sha384,
        PKCS1_WITH_SHA512 | PSS_WITH_SHA512 | ECDSA_WITH_P521_AND_SHA512 => SigHash::Sha512,
        ED25519 => SigHash::Direct,
        _ => return Err(unsupported_signature_algorithm_error(signature_algorithm)),
    };
    Ok((sig_type, hash))
}

// original: fmt.Errorf("unsupported signature algorithm: %#04x", ...)
fn unsupported_signature_algorithm_error(s: SignatureScheme) -> GoError {
    GoError::msg(format!("unsupported signature algorithm: 0x{:04x}", s))
}

pub fn legacy_type_and_hash_from_public_key(pub_key: &PublicKeyInfo) -> Result<(u8, SigHash), GoError> {
    match pub_key {
        PublicKeyInfo::Rsa(_) => Ok((SIGNATURE_PKCS1V15, SigHash::Direct)), // MD5SHA1 handled by caller
        PublicKeyInfo::Ecdsa(_) => Ok((SIGNATURE_ECDSA, SigHash::Sha1)),
        PublicKeyInfo::Ed25519(_) => Err(GoError::msg(
            "tls: Ed25519 public keys are not supported before TLS 1.2",
        )),
        PublicKeyInfo::Unsupported(name) => Err(GoError::msg(format!(
            "tls: unsupported public key: {}",
            name
        ))),
    }
}


// Test-only re-export of the manual PSS verifier.
#[cfg(test)]
pub fn verify_pss_for_test<D>(pub_key: &RsaPublicKey, signed: &[u8], sig: &[u8]) -> Result<(), GoError>
where
    D: rsa::sha2::Digest + rsa::signature::digest::FixedOutputReset + Clone,
{
    verify_pss::<D>(pub_key, signed, sig)
}
