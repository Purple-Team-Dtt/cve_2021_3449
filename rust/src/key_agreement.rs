// generateServerKeyExchange / processClientKeyExchange are unreachable from
// the CLI and omitted — see docs).
#![allow(dead_code)]
#![allow(clippy::needless_late_init)]

use rand::RngCore;
use rsa::Pkcs1v15Encrypt;
use rsa::pkcs1::DecodeRsaPublicKey;

use crate::auth::{legacy_type_and_hash_from_public_key, type_and_hash_from_signature_scheme, verify_handshake_signature, SigHash};
use crate::cipher_suites::KaKind;
use crate::common::{
    is_supported_signature_algorithm, CertificateDer, Config, PublicKeyInfo, VERSION_TLS12,
};
use crate::errors::{GoError, GoResult};
use crate::handshake_messages::ClientHelloMsg;
use crate::key_schedule::{curve_for_curve_id, generate_ecdhe_parameters, EcdheParameters};
use crate::prf::HashAlg;

pub const ERR_CLIENT_KEY_EXCHANGE: &str = "tls: invalid ClientKeyExchange message";
pub const ERR_SERVER_KEY_EXCHANGE: &str = "tls: invalid ServerKeyExchange message";

pub enum KeyAgreement {
    Rsa,
    Ecdhe {
        is_rsa: bool,
        version: u16,
        params: Option<EcdheParameters>,
        // ckx and preMasterSecret are generated in processServerKeyExchange
        // and returned in generateClientKeyExchange.
        ckx: Option<Vec<u8>>,
        pre_master_secret: Option<Vec<u8>>,
    },
}

impl KeyAgreement {
    pub fn new(kind: KaKind, version: u16) -> Self {
        match kind {
            KaKind::Rsa => KeyAgreement::Rsa,
            KaKind::EcdheRsa => KeyAgreement::Ecdhe { is_rsa: true, version, params: None, ckx: None, pre_master_secret: None },
            KaKind::EcdheEcdsa => KeyAgreement::Ecdhe { is_rsa: false, version, params: None, ckx: None, pre_master_secret: None },
        }
    }

    // Ported from: rsaKeyAgreement.generateClientKeyExchange
    pub fn generate_client_key_exchange(
        &mut self,
        _config: &Config,
        rand: &mut rand::rngs::OsRng,
        client_hello: &ClientHelloMsg,
        cert: &CertificateDer,
    ) -> GoResult<(Vec<u8>, Option<Vec<u8>>)> {
        match self {
            KeyAgreement::Rsa => {
                let mut pre_master_secret = vec![0u8; 48];
                pre_master_secret[0] = (client_hello.vers >> 8) as u8;
                pre_master_secret[1] = (client_hello.vers & 0xff) as u8;
                rand.fill_bytes(&mut pre_master_secret[2..]);

                let rsa_pub = match &cert.public_key {
                    PublicKeyInfo::Rsa(der) => rsa::RsaPublicKey::from_pkcs1_der(der)
                        .map_err(|_| GoError::msg("tls: invalid RSA public key"))?,
                    // original: `cert.PublicKey.(*rsa.PublicKey)` — an interface
                    // conversion that panics on mismatch. Replicated below.
                    _ => panic!("interface conversion: interface {{}} is not *rsa.PublicKey"),
                };
                let encrypted = rsa_pub
                    .encrypt(rand, Pkcs1v15Encrypt, &pre_master_secret)
                    .map_err(|e| GoError::msg(format!("crypto/rsa: {}", e)))?;
                let mut ckx = Vec::with_capacity(encrypted.len() + 2);
                ckx.push((encrypted.len() >> 8) as u8);
                ckx.push((encrypted.len() & 0xff) as u8);
                ckx.extend_from_slice(&encrypted);
                Ok((pre_master_secret, Some(ckx)))
            }
            KeyAgreement::Ecdhe { ckx, pre_master_secret, .. } => {
                match (ckx.clone(), pre_master_secret.clone()) {
                    (Some(ckx), Some(pms)) => Ok((pms, Some(ckx))),
                    _ => Err(GoError::msg("tls: missing ServerKeyExchange message")),
                }
            }
        }
    }

    // Ported from: ecdheKeyAgreement.processServerKeyExchange
    #[allow(unused_variables)]
    pub fn process_server_key_exchange_ecdhe(
        &mut self,
        config: &Config,
        rand: &mut rand::rngs::OsRng,
        client_hello: &ClientHelloMsg,
        server_hello: &crate::handshake_messages::ServerHelloMsg,
        cert: &CertificateDer,
        skx_key: &[u8],
    ) -> GoResult<()> {
        let (is_rsa, version) = match self {
            KeyAgreement::Ecdhe { is_rsa, version, .. } => (*is_rsa, *version),
            _ => return Err(GoError::msg(ERR_SERVER_KEY_EXCHANGE)),
        };

        let err = || GoError::msg(ERR_SERVER_KEY_EXCHANGE);

        if skx_key.len() < 4 {
            return Err(err());
        }
        if skx_key[0] != 3 {
            // named curve
            return Err(GoError::msg("tls: server selected unsupported curve"));
        }
        let curve_id = ((skx_key[1] as u16) << 8) | skx_key[2] as u16;

        let public_len = skx_key[3] as usize;
        if public_len + 4 > skx_key.len() {
            return Err(err());
        }
        let server_ecdhe_params = &skx_key[..4 + public_len];
        let public_key = &server_ecdhe_params[4..];

        let mut sig = &skx_key[4 + public_len..];
        if sig.len() < 2 {
            return Err(err());
        }

        if !curve_for_curve_id(curve_id) && curve_id != crate::common::X25519 {
            return Err(GoError::msg("tls: server selected unsupported curve"));
        }

        let params = generate_ecdhe_parameters(rand, curve_id)?;
        let pre_master_secret = match params.shared_key(public_key) {
            Some(p) => p,
            None => return Err(err()),
        };

        let our_public_key = params.public_key().to_vec();
        let mut ckx = Vec::with_capacity(1 + our_public_key.len());
        ckx.push(our_public_key.len() as u8);
        ckx.extend_from_slice(&our_public_key);

        let sig_type; let sig_hash;
        if version >= VERSION_TLS12 {
            let signature_algorithm = ((sig[0] as u16) << 8) | sig[1] as u16;
            sig = &sig[2..];
            if sig.len() < 2 {
                return Err(err());
            }
            if !is_supported_signature_algorithm(signature_algorithm, client_hello.supported_signature_algorithms()) {
                return Err(GoError::msg("tls: certificate used with invalid signature algorithm"));
            }
            let (t, h) = type_and_hash_from_signature_scheme(signature_algorithm)?;
            sig_type = t;
            sig_hash = h;
        } else {
            let (t, h) = legacy_type_and_hash_from_public_key(&cert.public_key)?;
            sig_type = t;
            sig_hash = if t == crate::common::SIGNATURE_PKCS1V15 { SigHash::Md5Sha1 } else { h };
        }
        if (sig_type == crate::common::SIGNATURE_PKCS1V15 || sig_type == crate::common::SIGNATURE_RSA_PSS) != is_rsa {
            return Err(err());
        }

        let sig_len = ((sig[0] as usize) << 8) | sig[1] as usize;
        if sig_len + 2 != sig.len() {
            return Err(err());
        }
        let sig = &sig[2..];

        let signed = hash_for_server_key_exchange(
            sig_type,
            sig_hash,
            version,
            client_hello.random(),
            server_hello.random(),
            server_ecdhe_params,
        );
        verify_handshake_signature(sig_type, &cert.public_key, sig_hash, &signed, sig)
            .map_err(|e| GoError::msg(format!("tls: invalid signature by the server certificate: {}", e)))?;

        match self {
            KeyAgreement::Ecdhe { params: p, ckx: c, pre_master_secret: m, .. } => {
                *p = Some(params);
                *c = Some(ckx);
                *m = Some(pre_master_secret);
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

// hashForServerKeyExchange
pub fn hash_for_server_key_exchange(
    sig_type: u8,
    sig_hash: SigHash,
    version: u16,
    client_random: &[u8],
    server_random: &[u8],
    server_ecdhe_params: &[u8],
) -> Vec<u8> {
    let slices = [client_random, server_random, server_ecdhe_params];
    if sig_type == crate::common::SIGNATURE_ED25519 {
        let mut signed = Vec::new();
        for s in &slices {
            signed.extend_from_slice(s);
        }
        return signed;
    }
    if version >= VERSION_TLS12 {
        let mut out = Vec::new();
        match sig_hash {
            SigHash::Sha256 => sha2::Sha256::chain_slices(&slices, &mut out),
            SigHash::Sha384 => sha2::Sha384::chain_slices(&slices, &mut out),
            SigHash::Sha512 => sha2::Sha512::chain_slices(&slices, &mut out),
            _ => {}
        }
        return out;
    }
    if sig_type == crate::common::SIGNATURE_ECDSA {
        return sha1_hash(&slices);
    }
    md5_sha1_hash(&slices)
}

trait ChainSlices {
    fn chain_slices(slices: &[&[u8]], out: &mut Vec<u8>);
}

impl<D: sha2::Digest + Default> ChainSlices for D {
    fn chain_slices(slices: &[&[u8]], out: &mut Vec<u8>) {
        let mut h = D::new();
        for s in slices {
            sha2::Digest::update(&mut h, s);
        }
        out.extend_from_slice(&sha2::Digest::finalize(h));
    }
}

fn sha1_hash(slices: &[&[u8]]) -> Vec<u8> {
    let mut h = sha1::Sha1::new();
    for s in slices {
        use sha1::Digest;
        h.update(s);
    }
    use sha1::Digest;
    h.finalize().to_vec()
}

fn md5_sha1_hash(slices: &[&[u8]]) -> Vec<u8> {
    let mut h = md5::Md5::new();
    for s in slices {
        use md5::Digest;
        h.update(s);
    }
    use md5::Digest;
    let md5sum = h.finalize().to_vec();
    let mut out = Vec::with_capacity(16 + 20);
    out.extend_from_slice(&md5sum);
    out.extend_from_slice(&sha1_hash(slices));
    out
}

// Silence unused imports used only in server-side paths.
#[allow(unused)]
fn _unused(_: &HashAlg) {}
