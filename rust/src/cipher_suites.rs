#![allow(dead_code)]
#![allow(clippy::large_enum_variant)]
#![allow(clippy::chunks_exact_to_as_chunks)]
#![allow(clippy::manual_div_ceil)]
use aes::Aes128;
use aes::Aes256;
use aes_gcm::aead::Aead as _;
use aes_gcm::aead::Payload;
use aes_gcm::{AesGcm, Nonce};
use aes_gcm::aead::consts::U12;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac as HmacMac};
use sha1::Sha1;
use sha2::Sha256;


use crate::key_agreement::KeyAgreement;

pub const SUITE_ECDHE: u32 = 1;
pub const SUITE_EC_SIGN: u32 = 2;
pub const SUITE_TLS12: u32 = 4;
pub const SUITE_SHA384: u32 = 8;
pub const SUITE_DEFAULT_OFF: u32 = 16;

pub const AEAD_NONCE_LENGTH: usize = 12;
pub const NONCE_PREFIX_LENGTH: usize = 4;

// Suite IDs (TLS cipher suite IDs)
pub const TLS_RSA_WITH_RC4_128_SHA: u16 = 0x0005;
pub const TLS_RSA_WITH_3DES_EDE_CBC_SHA: u16 = 0x000a;
pub const TLS_RSA_WITH_AES_128_CBC_SHA: u16 = 0x002f;
pub const TLS_RSA_WITH_AES_256_CBC_SHA: u16 = 0x0035;
pub const TLS_RSA_WITH_AES_128_CBC_SHA256: u16 = 0x003c;
pub const TLS_RSA_WITH_AES_128_GCM_SHA256: u16 = 0x009c;
pub const TLS_RSA_WITH_AES_256_GCM_SHA384: u16 = 0x009d;
pub const TLS_ECDHE_ECDSA_WITH_RC4_128_SHA: u16 = 0xc007;
pub const TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: u16 = 0xc009;
pub const TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: u16 = 0xc00a;
pub const TLS_ECDHE_RSA_WITH_RC4_128_SHA: u16 = 0xc011;
pub const TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: u16 = 0xc012;
pub const TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: u16 = 0xc013;
pub const TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: u16 = 0xc014;
pub const TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: u16 = 0xc023;
pub const TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: u16 = 0xc027;
pub const TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: u16 = 0xc02f;
pub const TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: u16 = 0xc02b;
pub const TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: u16 = 0xc030;
pub const TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: u16 = 0xc02c;
pub const TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305: u16 = 0xcca8;
pub const TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305: u16 = 0xcca9;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KaKind {
    Rsa,
    EcdheRsa,
    EcdheEcdsa,
}

/// Suite used only to construct the initial (immediately replaced)
/// FinishedHash placeholder.
pub const PLACEHOLDER_SUITE: CipherSuite = CipherSuite {
    id: 0,
    key_len: 0,
    mac_len: 0,
    iv_len: 0,
    ka: KaKind::Rsa,
    flags: 0,
    bulk: None,
    aead: None,
};

/// Bulk cipher kinds for CBC / stream suites.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BulkKind {
    Aes,
    TripleDes,
    Rc4,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AeadKind {
    AesGcm,
    ChaCha20Poly1305,
}

pub struct CipherSuite {
    pub id: u16,
    pub key_len: usize,
    pub mac_len: usize,
    pub iv_len: usize,
    pub ka: KaKind,
    pub flags: u32,
    pub bulk: Option<BulkKind>,
    pub aead: Option<AeadKind>,
}

macro_rules! suite {
    ($id:expr, $key:expr, $mac:expr, $iv:expr, $ka:expr, $flags:expr, $bulk:expr, $aead:expr) => {
        CipherSuite {
            id: $id,
            key_len: $key,
            mac_len: $mac,
            iv_len: $iv,
            ka: $ka,
            flags: $flags,
            bulk: $bulk,
            aead: $aead,
        }
    };
}

pub fn cipher_suites() -> &'static [CipherSuite] {
    static TABLE: std::sync::OnceLock<Vec<CipherSuite>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        use BulkKind::*;
        use KaKind::*;
        vec![
            suite!(TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, 32, 0, 12, EcdheRsa, SUITE_ECDHE | SUITE_TLS12, None, Some(AeadKind::ChaCha20Poly1305)),
            suite!(TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305, 32, 0, 12, EcdheEcdsa, SUITE_ECDHE | SUITE_EC_SIGN | SUITE_TLS12, None, Some(AeadKind::ChaCha20Poly1305)),
            suite!(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 16, 0, 4, EcdheRsa, SUITE_ECDHE | SUITE_TLS12, None, Some(AeadKind::AesGcm)),
            suite!(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 16, 0, 4, EcdheEcdsa, SUITE_ECDHE | SUITE_EC_SIGN | SUITE_TLS12, None, Some(AeadKind::AesGcm)),
            suite!(TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, 32, 0, 4, EcdheRsa, SUITE_ECDHE | SUITE_TLS12 | SUITE_SHA384, None, Some(AeadKind::AesGcm)),
            suite!(TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, 32, 0, 4, EcdheEcdsa, SUITE_ECDHE | SUITE_EC_SIGN | SUITE_TLS12 | SUITE_SHA384, None, Some(AeadKind::AesGcm)),
            suite!(TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, 16, 32, 16, EcdheRsa, SUITE_ECDHE | SUITE_TLS12 | SUITE_DEFAULT_OFF, Some(Aes), None),
            suite!(TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, 16, 20, 16, EcdheRsa, SUITE_ECDHE, Some(Aes), None),
            suite!(TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, 16, 32, 16, EcdheEcdsa, SUITE_ECDHE | SUITE_EC_SIGN | SUITE_TLS12 | SUITE_DEFAULT_OFF, Some(Aes), None),
            suite!(TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, 16, 20, 16, EcdheEcdsa, SUITE_ECDHE | SUITE_EC_SIGN, Some(Aes), None),
            suite!(TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, 32, 20, 16, EcdheRsa, SUITE_ECDHE, Some(Aes), None),
            suite!(TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, 32, 20, 16, EcdheEcdsa, SUITE_ECDHE | SUITE_EC_SIGN, Some(Aes), None),
            suite!(TLS_RSA_WITH_AES_128_GCM_SHA256, 16, 0, 4, Rsa, SUITE_TLS12, None, Some(AeadKind::AesGcm)),
            suite!(TLS_RSA_WITH_AES_256_GCM_SHA384, 32, 0, 4, Rsa, SUITE_TLS12 | SUITE_SHA384, None, Some(AeadKind::AesGcm)),
            suite!(TLS_RSA_WITH_AES_128_CBC_SHA256, 16, 32, 16, Rsa, SUITE_TLS12 | SUITE_DEFAULT_OFF, Some(Aes), None),
            suite!(TLS_RSA_WITH_AES_128_CBC_SHA, 16, 20, 16, Rsa, 0, Some(Aes), None),
            suite!(TLS_RSA_WITH_AES_256_CBC_SHA, 32, 20, 16, Rsa, 0, Some(Aes), None),
            suite!(TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, 24, 20, 8, EcdheRsa, SUITE_ECDHE, Some(TripleDes), None),
            suite!(TLS_RSA_WITH_3DES_EDE_CBC_SHA, 24, 20, 8, Rsa, 0, Some(TripleDes), None),
            // RC4-based cipher suites are disabled by default.
            suite!(TLS_RSA_WITH_RC4_128_SHA, 16, 20, 0, Rsa, SUITE_DEFAULT_OFF, Some(Rc4), None),
            suite!(TLS_ECDHE_RSA_WITH_RC4_128_SHA, 16, 20, 0, EcdheRsa, SUITE_ECDHE | SUITE_DEFAULT_OFF, Some(Rc4), None),
            suite!(TLS_ECDHE_ECDSA_WITH_RC4_128_SHA, 16, 20, 0, EcdheEcdsa, SUITE_ECDHE | SUITE_EC_SIGN | SUITE_DEFAULT_OFF, Some(Rc4), None),
        ]
    })
}

pub fn default_cipher_suites() -> Vec<u16> {
    let top = [
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    ];
    let mut out = Vec::with_capacity(cipher_suites().len());
    out.extend_from_slice(&top);
    'next: for suite in cipher_suites() {
        if suite.flags & SUITE_DEFAULT_OFF != 0 {
            continue;
        }
        for &existing in &out {
            if existing == suite.id {
                continue 'next;
            }
        }
        out.push(suite.id);
    }
    out
}

pub fn mutual_cipher_suite(have: &[u16], want: u16) -> Option<&'static CipherSuite> {
    if have.contains(&want) {
        cipher_suite_by_id(want)
    } else {
        None
    }
}

pub fn cipher_suite_by_id(id: u16) -> Option<&'static CipherSuite> {
    cipher_suites().iter().find(|&s| s.id == id)
}

pub fn ka_for_suite(kind: KaKind, version: u16) -> KeyAgreement {
    match kind {
        KaKind::Rsa => KeyAgreement::Rsa,
        KaKind::EcdheRsa => KeyAgreement::Ecdhe { is_rsa: true, version, params: None, ckx: None, pre_master_secret: None },
        KaKind::EcdheEcdsa => KeyAgreement::Ecdhe { is_rsa: false, version, params: None, ckx: None, pre_master_secret: None },
    }
}

/// cipher / MAC state for one direction. Returns (cipher, mac, fixed-cbc-iv).
pub fn bulk_for_suite(
    suite: &CipherSuite,
    key: &[u8],
    iv: &[u8],
    mac_key: &[u8],
    _version: u16,
    _is_read: bool,
) -> (Bulk, Option<Mac>, Vec<u8>) {
    match suite.aead {
        Some(AeadKind::AesGcm) => (Bulk::Aead(aead_aes_gcm(key, iv)), None, Vec::new()),
        Some(AeadKind::ChaCha20Poly1305) => (
            Bulk::Aead(aead_chacha20_poly1305(key, iv)),
            None,
            Vec::new(),
        ),
        None => match suite.bulk {
            Some(BulkKind::Rc4) => {
                use cbc::cipher::KeyInit;
                let cipher = rc4::Rc4::new_from_slice(key).expect("invalid RC4 key");
                (Bulk::Rc4(cipher), Some(mac_sha1(mac_key)), Vec::new())
            }
            Some(BulkKind::Aes) | Some(BulkKind::TripleDes) => {
                let kind = suite.bulk.unwrap();
                let mac = if suite.mac_len == 32 {
                    mac_sha256(mac_key)
                } else {
                    mac_sha1(mac_key)
                };
                (
                    Bulk::Cbc { kind, key: key.to_vec() },
                    Some(mac),
                    iv.to_vec(),
                )
            }
            None => panic!("tls: internal error: suite without cipher"),
        },
    }
}


/// tls10MAC: output = HMAC(key, seq || header || data). the original reuses and resets
/// the instance; a fresh HMAC per call produces identical bytes.
pub enum Mac {
    Sha1 { key: Vec<u8> },
    Sha256 { key: Vec<u8> },
}

impl Mac {
    pub fn size(&self) -> usize {
        match self {
            Mac::Sha1 { .. } => 20,
            Mac::Sha256 { .. } => 32,
        }
    }

    pub fn mac(&self, seq: &[u8], header: &[u8], data: &[u8], extra: &[u8]) -> Vec<u8> {
        match self {
            Mac::Sha1 { key } => {
                let mut h = <Hmac<Sha1> as cbc::cipher::KeyInit>::new_from_slice(key).unwrap();
                hmac::digest::Update::update(&mut h, seq);
                hmac::digest::Update::update(&mut h, header);
                hmac::digest::Update::update(&mut h, data);
                // the original feeds `extra` into the MAC after computing the result
                // purely for timing normalization; the output is unaffected.
                let res = h.clone().finalize().into_bytes().to_vec();
                if !extra.is_empty() {
                    hmac::digest::Update::update(&mut h, extra);
                }
                res
            }
            Mac::Sha256 { key } => {
                let mut h = <Hmac<Sha256> as cbc::cipher::KeyInit>::new_from_slice(key).unwrap();
                hmac::digest::Update::update(&mut h, seq);
                hmac::digest::Update::update(&mut h, header);
                hmac::digest::Update::update(&mut h, data);
                // the original feeds `extra` into the MAC after computing the result
                // purely for timing normalization; the output is unaffected.
                let res = h.clone().finalize().into_bytes().to_vec();
                if !extra.is_empty() {
                    hmac::digest::Update::update(&mut h, extra);
                }
                res
            }
        }
    }
}

pub fn mac_sha1(key: &[u8]) -> Mac {
    Mac::Sha1 { key: key.to_vec() }
}

pub fn mac_sha256(key: &[u8]) -> Mac {
    Mac::Sha256 { key: key.to_vec() }
}


pub enum Aead {
    Gcm {
        inner: GcmInner,
        nonce: [u8; AEAD_NONCE_LENGTH],
    },
    ChaCha {
        inner: ChaCha20Poly1305,
        nonce_mask: [u8; AEAD_NONCE_LENGTH],
    },
}

pub enum GcmInner {
    A128(AesGcm<Aes128, U12>),
    A256(AesGcm<Aes256, U12>),
}

impl Aead {
    pub fn explicit_nonce_len(&self) -> usize {
        match self {
            // Ported from: prefixNonceAEAD.explicitNonceLen
            Aead::Gcm { .. } => AEAD_NONCE_LENGTH - NONCE_PREFIX_LENGTH,
            // Ported from: xorNonceAEAD.explicitNonceLen
            Aead::ChaCha { .. } => 0,
        }
    }

    // Ported from: prefixNonceAEAD.Seal / xorNonceAEAD.Seal
    pub fn seal(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        match self {
            Aead::Gcm { inner, nonce: prefix } => {
                let mut n = *prefix;
                n[4..].copy_from_slice(nonce);
                let nonce = Nonce::<U12>::from_slice(&n);
                let payload = Payload { msg: plaintext, aad };
                match inner {
                    GcmInner::A128(g) => g.encrypt(nonce, payload).unwrap_or_default(),
                    GcmInner::A256(g) => g.encrypt(nonce, payload).unwrap_or_default(),
                }
            }
            Aead::ChaCha { inner, nonce_mask } => {
                let mut mask = *nonce_mask;
                for (i, b) in nonce.iter().enumerate() {
                    mask[4 + i] ^= b;
                }
                let nonce = chacha20poly1305::Nonce::from_slice(&mask);
                inner
                    .encrypt(nonce, Payload { msg: plaintext, aad })
                    .unwrap_or_default()
            }
        }
    }

    // Ported from: prefixNonceAEAD.Open / xorNonceAEAD.Open
    pub fn open(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        match self {
            Aead::Gcm { inner, nonce: prefix } => {
                let mut n = *prefix;
                n[4..].copy_from_slice(nonce);
                let nonce = Nonce::<U12>::from_slice(&n);
                let payload = Payload { msg: ciphertext, aad };
                match inner {
                    GcmInner::A128(g) => g.decrypt(nonce, payload).ok(),
                    GcmInner::A256(g) => g.decrypt(nonce, payload).ok(),
                }
            }
            Aead::ChaCha { inner, nonce_mask } => {
                let mut mask = *nonce_mask;
                for (i, b) in nonce.iter().enumerate() {
                    mask[4 + i] ^= b;
                }
                let nonce = chacha20poly1305::Nonce::from_slice(&mask);
                inner.decrypt(nonce, Payload { msg: ciphertext, aad }).ok()
            }
        }
    }
}

pub fn aead_aes_gcm(key: &[u8], nonce_prefix: &[u8]) -> Aead {
    if nonce_prefix.len() != NONCE_PREFIX_LENGTH {
        panic!("tls: internal error: wrong nonce length");
    }
    let mut nonce = [0u8; AEAD_NONCE_LENGTH];
    nonce[..NONCE_PREFIX_LENGTH].copy_from_slice(nonce_prefix);
    let inner = match key.len() {
        16 => GcmInner::A128(AesGcm::<Aes128, U12>::new_from_slice(key).unwrap()),
        32 => GcmInner::A256(AesGcm::<Aes256, U12>::new_from_slice(key).unwrap()),
        _ => panic!("invalid AES key size"),
    };
    Aead::Gcm { inner, nonce }
}

pub fn aead_chacha20_poly1305(key: &[u8], nonce_mask: &[u8]) -> Aead {
    if nonce_mask.len() != AEAD_NONCE_LENGTH {
        panic!("tls: internal error: wrong nonce length");
    }
    let mut mask = [0u8; AEAD_NONCE_LENGTH];
    mask.copy_from_slice(nonce_mask);
    Aead::ChaCha {
        inner: ChaCha20Poly1305::new_from_slice(key).unwrap(),
        nonce_mask: mask,
    }
}


/// Runtime bulk-cipher state for one direction. CBC suites re-derive the
/// block mode per record from the record's IV (equivalent to the original SetIV).
pub enum Bulk {
    Rc4(rc4::Rc4<rc4::consts::U16>),
    Cbc { kind: BulkKind, key: Vec<u8> },
    Aead(Aead),
}

impl Bulk {
    // Ported from: cbcMode.BlockSize
    pub fn block_size(&self) -> usize {
        match self {
            Bulk::Cbc { kind, .. } => match kind {
                BulkKind::Aes => 16,
                BulkKind::TripleDes => 8,
                BulkKind::Rc4 => 1, // unreachable for CBC
            },
            _ => 0,
        }
    }

    pub fn is_cbc(&self) -> bool {
        matches!(self, Bulk::Cbc { .. })
    }

    // Ported from: cipher.NewCBCEncrypter + CryptBlocks
    pub fn cbc_encrypt(&self, iv: &[u8], data: &mut [u8]) {
        use cbc::cipher::Block;
        match self {
            Bulk::Cbc { kind: BulkKind::Aes, key } if key.len() == 16 => {
                let mut enc = AesCbcEnc128::new_from_slices(key, iv).unwrap();
                for chunk in data.chunks_exact_mut(16) {
                    enc.encrypt_block_mut(Block::<aes::Aes128>::from_mut_slice(chunk));
                }
            }
            Bulk::Cbc { kind: BulkKind::Aes, key } => {
                let mut enc = AesCbcEnc256::new_from_slices(key, iv).unwrap();
                for chunk in data.chunks_exact_mut(16) {
                    enc.encrypt_block_mut(Block::<Aes256>::from_mut_slice(chunk));
                }
            }
            Bulk::Cbc { kind: BulkKind::TripleDes, key } => {
                let mut enc = TdesCbcEnc::new_from_slices(key, iv).unwrap();
                for chunk in data.chunks_exact_mut(8) {
                    enc.encrypt_block_mut(Block::<des::TdesEde2>::from_mut_slice(chunk));
                }
            }
            _ => panic!("unknown cipher type"),
        }
    }

    // Ported from: cipher.NewCBCDecrypter + CryptBlocks
    pub fn cbc_decrypt(&self, iv: &[u8], data: &mut [u8]) {
        use cbc::cipher::Block;
        match self {
            Bulk::Cbc { kind: BulkKind::Aes, key } if key.len() == 16 => {
                let mut dec = AesCbcDec128::new_from_slices(key, iv).unwrap();
                for chunk in data.chunks_exact_mut(16) {
                    dec.decrypt_block_mut(Block::<aes::Aes128>::from_mut_slice(chunk));
                }
            }
            Bulk::Cbc { kind: BulkKind::Aes, key } => {
                let mut dec = AesCbcDec256::new_from_slices(key, iv).unwrap();
                for chunk in data.chunks_exact_mut(16) {
                    dec.decrypt_block_mut(Block::<Aes256>::from_mut_slice(chunk));
                }
            }
            Bulk::Cbc { kind: BulkKind::TripleDes, key } => {
                let mut dec = TdesCbcDec::new_from_slices(key, iv).unwrap();
                for chunk in data.chunks_exact_mut(8) {
                    dec.decrypt_block_mut(Block::<des::TdesEde2>::from_mut_slice(chunk));
                }
            }
            _ => panic!("unknown cipher type"),
        }
    }
}

pub type AesCbcEnc128 = cbc::Encryptor<aes::Aes128>;
pub type AesCbcEnc256 = cbc::Encryptor<Aes256>;
pub type TdesCbcEnc = cbc::Encryptor<des::TdesEde2>;
pub type AesCbcDec128 = cbc::Decryptor<aes::Aes128>;
pub type AesCbcDec256 = cbc::Decryptor<Aes256>;
pub type TdesCbcDec = cbc::Decryptor<des::TdesEde2>;
