// x509 certificate parsing shim: extracts exactly what the handshake needs
// (raw DER, public key type + key material) using x509-parser.
// Approved deviation: parse-error texts come from x509-parser, not the original
// crypto/x509 (see docs).
#![allow(dead_code)]

use x509_parser::prelude::*;

use crate::common::{CertificateDer, EcdsaPublicKey, PublicKeyInfo, CURVE_P256, CURVE_P384, CURVE_P521};

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_ED25519: &str = "1.3.101.112";
const OID_CURVE_P256: &str = "1.2.840.10045.3.1.7";
const OID_CURVE_P384: &str = "1.3.132.0.34";
const OID_CURVE_P521: &str = "1.3.132.0.35";

/// the original %T names for public key types, used in
/// "tls: server's certificate contains an unsupported type of public key: %T".
pub fn go_type_name_of_pubkey(oid: &str) -> &'static str {
    match oid {
        OID_RSA_ENCRYPTION => "*rsa.PublicKey",
        OID_EC_PUBLIC_KEY => "*ecdsa.PublicKey",
        OID_ED25519 => "ed25519.PublicKey",
        // the original x509 maps all other RSA variants (PSS/OAEP OIDs) to rsa keys.
        s if s.starts_with("1.2.840.113549.1.1.") => "*rsa.PublicKey",
        s if s.starts_with("1.2.840.10045.") => "*ecdsa.PublicKey",
        _ => "*big.Int",
    }
}

pub fn parse_certificate(der: &[u8]) -> Result<CertificateDer, String> {
    let (rem, cert) = X509Certificate::from_der(der).map_err(|e| format!("{}", e))?;
    if !rem.is_empty() {
        return Err("x509: trailing data after certificate".to_string());
    }

    let alg_oid = cert
        .tbs_certificate
        .subject_pki
        .algorithm
        .algorithm
        .to_id_string();
    let spki_bits = cert.tbs_certificate.subject_pki.subject_public_key.data;

    let public_key = match alg_oid.as_str() {
        OID_RSA_ENCRYPTION => PublicKeyInfo::Rsa(spki_bits.to_vec()),
        OID_EC_PUBLIC_KEY => {
            // The algorithm parameters carry the curve OID.
            let curve_oid = cert
                .tbs_certificate
                .subject_pki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
                .ok_or_else(|| "x509: invalid EC parameters".to_string())?;
            let curve = match curve_oid.as_str() {
                OID_CURVE_P256 => CURVE_P256,
                OID_CURVE_P384 => CURVE_P384,
                OID_CURVE_P521 => CURVE_P521,
                _ => {
                    // the original parses other curves (e.g. secp224r1) into ecdsa keys;
                    // verifyServerCertificate accepts the parse and the type
                    // check passes, but signature verification would fail.
                    // Model unknown curves by their OID presence; the
                    // handshake treats them as ECDSA.
                    0u16
                }
            };
            PublicKeyInfo::Ecdsa(EcdsaPublicKey {
                curve,
                point: spki_bits.to_vec(),
            })
        }
        OID_ED25519 => {
            let mut key = [0u8; 32];
            if spki_bits.len() != 32 {
                return Err("x509: invalid Ed25519 public key".to_string());
            }
            key.copy_from_slice(&spki_bits);
            PublicKeyInfo::Ed25519(key)
        }
        other => {
            // Parsed fine, but verifyServerCertificate's type switch rejects
            // it (original: alertUnsupportedCertificate with the %T name).
            PublicKeyInfo::Unsupported(go_type_name_of_pubkey(other).to_string())
        }
    };

    Ok(CertificateDer {
        raw: der.to_vec(),
        public_key,
    })
}
