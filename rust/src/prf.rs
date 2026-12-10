#![allow(dead_code)]
#![allow(clippy::manual_div_ceil)]
#![allow(clippy::too_many_arguments)]

use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};

use crate::cipher_suites::{CipherSuite, SUITE_SHA384};
use crate::common::{VERSION_TLS10, VERSION_TLS11, VERSION_TLS12};

pub const MASTER_SECRET_LENGTH: usize = 48;
pub const FINISHED_VERIFY_LENGTH: usize = 12;

pub const MASTER_SECRET_LABEL: &[u8] = b"master secret";
pub const KEY_EXPANSION_LABEL: &[u8] = b"key expansion";
pub const CLIENT_FINISHED_LABEL: &[u8] = b"client finished";
pub const SERVER_FINISHED_LABEL: &[u8] = b"server finished";

/// Incremental hash supporting the algorithms the fork uses, cloneable so
/// `finishedHash` can be duplicated like the original dual hash.Hash fields.
#[derive(Clone)]
pub enum HashState {
    Md5(Md5),
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
}

impl HashState {
    pub fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Md5 => HashState::Md5(Md5::new()),
            HashAlg::Sha1 => HashState::Sha1(Sha1::new()),
            HashAlg::Sha256 => HashState::Sha256(Sha256::new()),
            HashAlg::Sha384 => HashState::Sha384(Sha384::new()),
        }
    }

    pub fn write(&mut self, msg: &[u8]) {
        match self {
            HashState::Md5(h) => h.update(msg),
            HashState::Sha1(h) => h.update(msg),
            HashState::Sha256(h) => h.update(msg),
            HashState::Sha384(h) => h.update(msg),
        }
    }

    pub fn sum(&self) -> Vec<u8> {
        match self {
            HashState::Md5(h) => h.clone().finalize().to_vec(),
            HashState::Sha1(h) => h.clone().finalize().to_vec(),
            HashState::Sha256(h) => h.clone().finalize().to_vec(),
            HashState::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HashAlg {
    Md5,
    Sha1,
    Sha256,
    Sha384,
}

// HMAC instance with Reset — a fresh instance yields identical bytes)
pub fn p_hash(result: &mut [u8], secret: &[u8], seed: &[u8], alg: HashAlg) {
    macro_rules! impl_p_hash {
        ($H:ty) => {{
            let mut h = <Hmac<$H>>::new_from_slice(secret).unwrap();
            hmac::Mac::update(&mut h, seed);
            let mut a = h.clone().finalize().into_bytes().to_vec();

            let mut j = 0;
            while j < result.len() {
                let mut h = <Hmac<$H>>::new_from_slice(secret).unwrap();
                hmac::Mac::update(&mut h, &a);
                hmac::Mac::update(&mut h, seed);
                let b = h.finalize().into_bytes().to_vec();
                let n = std::cmp::min(b.len(), result.len() - j);
                result[j..j + n].copy_from_slice(&b[..n]);
                j += b.len();

                let mut h = <Hmac<$H>>::new_from_slice(secret).unwrap();
                hmac::Mac::update(&mut h, &a);
                a = h.finalize().into_bytes().to_vec();
            }
        }};
    }
    match alg {
        HashAlg::Md5 => impl_p_hash!(Md5),
        HashAlg::Sha1 => impl_p_hash!(Sha1),
        HashAlg::Sha256 => impl_p_hash!(Sha256),
        HashAlg::Sha384 => impl_p_hash!(Sha384),
    }
}

pub fn prf10(result: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
    let mut label_and_seed = Vec::with_capacity(label.len() + seed.len());
    label_and_seed.extend_from_slice(label);
    label_and_seed.extend_from_slice(seed);

    // splitPreMasterSecret
    let split = (secret.len() + 1) / 2;
    let s1 = &secret[..split];
    let s2 = &secret[secret.len() / 2..];

    let mut result2 = vec![0u8; result.len()];
    p_hash(result, s1, &label_and_seed, HashAlg::Md5);
    p_hash(&mut result2, s2, &label_and_seed, HashAlg::Sha1);
    for (r, b) in result.iter_mut().zip(result2.iter()) {
        *r ^= b;
    }
}

pub fn prf12(alg: HashAlg) -> impl Fn(&mut [u8], &[u8], &[u8], &[u8]) {
    move |result: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]| {
        let mut label_and_seed = Vec::with_capacity(label.len() + seed.len());
        label_and_seed.extend_from_slice(label);
        label_and_seed.extend_from_slice(seed);
        p_hash(result, secret, &label_and_seed, alg);
    }
}

type PrfFn = Box<dyn Fn(&mut [u8], &[u8], &[u8], &[u8])>;

pub fn prf_and_hash_for_version(version: u16, suite: &CipherSuite) -> (PrfFn, Option<HashAlg>) {
    match version {
        VERSION_TLS10 | VERSION_TLS11 => (Box::new(prf10), None),
        VERSION_TLS12 => {
            if suite.flags & SUITE_SHA384 != 0 {
                (Box::new(prf12(HashAlg::Sha384)), Some(HashAlg::Sha384))
            } else {
                (Box::new(prf12(HashAlg::Sha256)), Some(HashAlg::Sha256))
            }
        }
        _ => panic!("unknown version"),
    }
}

pub fn prf_for_version(version: u16, suite: &CipherSuite) -> PrfFn {
    prf_and_hash_for_version(version, suite).0
}

pub fn master_from_pre_master_secret(
    version: u16,
    suite: &CipherSuite,
    pre_master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
) -> Vec<u8> {
    let mut seed = Vec::with_capacity(client_random.len() + server_random.len());
    seed.extend_from_slice(client_random);
    seed.extend_from_slice(server_random);

    let mut master_secret = vec![0u8; MASTER_SECRET_LENGTH];
    prf_for_version(version, suite)(
        &mut master_secret,
        pre_master_secret,
        MASTER_SECRET_LABEL,
        &seed,
    );
    master_secret
}

#[allow(clippy::type_complexity)]
pub fn keys_from_master_secret(
    version: u16,
    suite: &CipherSuite,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    mac_len: usize,
    key_len: usize,
    iv_len: usize,
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut seed = Vec::with_capacity(server_random.len() + client_random.len());
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);

    let n = 2 * mac_len + 2 * key_len + 2 * iv_len;
    let mut key_material = vec![0u8; n];
    prf_for_version(version, suite)(
        &mut key_material,
        master_secret,
        KEY_EXPANSION_LABEL,
        &seed,
    );

    let mut off = 0;
    let client_mac = key_material[off..off + mac_len].to_vec();
    off += mac_len;
    let server_mac = key_material[off..off + mac_len].to_vec();
    off += mac_len;
    let client_key = key_material[off..off + key_len].to_vec();
    off += key_len;
    let server_key = key_material[off..off + key_len].to_vec();
    off += key_len;
    let client_iv = key_material[off..off + iv_len].to_vec();
    off += iv_len;
    let server_iv = key_material[off..off + iv_len].to_vec();
    (client_mac, server_mac, client_key, server_key, client_iv, server_iv)
}

#[derive(Clone)]
pub struct FinishedHash {
    pub client: HashState,
    pub server: HashState,
    pub client_md5: Option<HashState>,
    pub server_md5: Option<HashState>,
    pub buffer: Option<Vec<u8>>,
    pub version: u16,
    pub prf: std::rc::Rc<PrfFn>,
}

impl FinishedHash {
    pub fn new(version: u16, cipher_suite: &CipherSuite) -> Self {
        let buffer = if version >= VERSION_TLS12 { Some(Vec::new()) } else { None };
        let (prf, hash) = prf_and_hash_for_version(version, cipher_suite);
        match hash {
            Some(alg) => FinishedHash {
                client: HashState::new(alg),
                server: HashState::new(alg),
                client_md5: None,
                server_md5: None,
                buffer,
                version,
                prf: std::rc::Rc::new(prf),
            },
            None => FinishedHash {
                client: HashState::new(HashAlg::Sha1),
                server: HashState::new(HashAlg::Sha1),
                client_md5: Some(HashState::new(HashAlg::Md5)),
                server_md5: Some(HashState::new(HashAlg::Md5)),
                buffer,
                version,
                prf: std::rc::Rc::new(prf),
            },
        }
    }

    pub fn write(&mut self, msg: &[u8]) {
        self.client.write(msg);
        self.server.write(msg);
        if self.version < VERSION_TLS12 {
            self.client_md5.as_mut().unwrap().write(msg);
            self.server_md5.as_mut().unwrap().write(msg);
        }
        if let Some(buffer) = &mut self.buffer {
            buffer.extend_from_slice(msg);
        }
    }

    pub fn sum(&self) -> Vec<u8> {
        if self.version >= VERSION_TLS12 {
            return self.client.sum();
        }
        let mut out = self.client_md5.as_ref().unwrap().sum();
        out.extend_from_slice(&self.client.sum());
        out
    }

    pub fn client_sum(&self, master_secret: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; FINISHED_VERIFY_LENGTH];
        (self.prf)(out.as_mut_slice(), master_secret, CLIENT_FINISHED_LABEL, &self.sum());
        out
    }

    pub fn server_sum(&self, master_secret: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; FINISHED_VERIFY_LENGTH];
        (self.prf)(out.as_mut_slice(), master_secret, SERVER_FINISHED_LABEL, &self.sum());
        out
    }

    pub fn discard_handshake_buffer(&mut self) {
        self.buffer = None;
    }
}
