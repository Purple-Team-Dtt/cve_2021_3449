// live code; the TLS 1.3 key-schedule labels in the original are dead and
// not ported (see docs).
#![allow(dead_code)]


use rand::rngs::OsRng;
use rand::RngCore;
use elliptic_curve::sec1::ToEncodedPoint;
use crate::common::{CURVE_P256, CURVE_P384, CURVE_P521, CurveID, X25519};
use crate::errors::GoError;

pub enum EcdheParameters {
    Nist {
        curve_id: CurveID,
        private_key: Vec<u8>,
        public_key: Vec<u8>, // uncompressed SEC1 point
    },
    X25519 {
        private_key: [u8; 32],
        public_key: [u8; 32],
    },
}

impl EcdheParameters {
    pub fn curve_id(&self) -> CurveID {
        match self {
            EcdheParameters::Nist { curve_id, .. } => *curve_id,
            EcdheParameters::X25519 { .. } => X25519,
        }
    }

    pub fn public_key(&self) -> &[u8] {
        match self {
            EcdheParameters::Nist { public_key, .. } => public_key,
            EcdheParameters::X25519 { public_key, .. } => public_key,
        }
    }

    // with elliptic.Unmarshal (on-curve check) and returns the shared X
    // coordinate left-padded to the curve byte size — matching RustCrypto's
    // `ecdh::diffie_hellman`, whose SharedSecret is exactly that.
    pub fn shared_key(&self, peer_public_key: &[u8]) -> Option<Vec<u8>> {
        match self {
            EcdheParameters::Nist { curve_id, private_key, .. } => match *curve_id {
                CURVE_P256 => {
                    let sk = p256::SecretKey::from_slice(private_key).ok()?;
                    let pk = p256::PublicKey::from_sec1_bytes(peer_public_key).ok()?;
                    let shared = elliptic_curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                    Some(shared.raw_secret_bytes().to_vec())
                }
                CURVE_P384 => {
                    let sk = p384::SecretKey::from_slice(private_key).ok()?;
                    let pk = p384::PublicKey::from_sec1_bytes(peer_public_key).ok()?;
                    let shared = elliptic_curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                    Some(shared.raw_secret_bytes().to_vec())
                }
                CURVE_P521 => {
                    let sk = p521::SecretKey::from_slice(private_key).ok()?;
                    let pk = p521::PublicKey::from_sec1_bytes(peer_public_key).ok()?;
                    let shared = elliptic_curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                    Some(shared.raw_secret_bytes().to_vec())
                }
                _ => None,
            },
            EcdheParameters::X25519 { private_key, .. } => {
                let sk = x25519_dalek::StaticSecret::from(*private_key);
                let pk_arr: [u8; 32] = peer_public_key.try_into().ok()?;
                let pk = x25519_dalek::PublicKey::from(pk_arr);
                Some(sk.diffie_hellman(&pk).to_bytes().to_vec())
            }
        }
    }
}

pub fn generate_ecdhe_parameters(_rand: &mut rand::rngs::OsRng, curve_id: CurveID) -> Result<EcdheParameters, GoError> {
    if curve_id == X25519 {
        let mut private_key = [0u8; 32];
        _rand.fill_bytes(&mut private_key);
        let sk = x25519_dalek::StaticSecret::from(private_key);
        let public_key = x25519_dalek::PublicKey::from(&sk);
        return Ok(EcdheParameters::X25519 {
            private_key,
            public_key: public_key.to_bytes(),
        });
    }

    // Ported from: elliptic.GenerateKey — random scalar in [1, n-1], then
    // the uncompressed SEC1 public point.
    match curve_id {
        CURVE_P256 => {
            let sk = p256::SecretKey::random(&mut OsRng);
            Ok(EcdheParameters::Nist {
                curve_id,
                private_key: sk.to_bytes().to_vec(),
                public_key: sk.public_key().to_encoded_point(false).as_bytes().to_vec(),
            })
        }
        CURVE_P384 => {
            let sk = p384::SecretKey::random(&mut OsRng);
            Ok(EcdheParameters::Nist {
                curve_id,
                private_key: sk.to_bytes().to_vec(),
                public_key: sk.public_key().to_encoded_point(false).as_bytes().to_vec(),
            })
        }
        CURVE_P521 => {
            let sk = p521::SecretKey::random(&mut OsRng);
            Ok(EcdheParameters::Nist {
                curve_id,
                private_key: sk.to_bytes().to_vec(),
                public_key: sk.public_key().to_encoded_point(false).as_bytes().to_vec(),
            })
        }
        _ => Err(GoError::msg("tls: internal error: unsupported curve")),
    }
}

pub fn curve_for_curve_id(id: CurveID) -> bool {
    matches!(id, CURVE_P256 | CURVE_P384 | CURVE_P521)
}
