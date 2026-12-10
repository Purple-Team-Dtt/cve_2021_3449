// Differential test: verify a reference-generated RSA-PSS signature.
#![allow(clippy::manual_div_ceil, clippy::needless_borrows_for_generic_args)]
#[cfg(test)]
mod tests {
    #[test]
    fn verify_go_pss_signature() {
        use sha2::Sha256;
        let n_hex = std::env::var("VEC_N").unwrap_or_default();
        let sig_hex = std::env::var("VEC_SIG").unwrap_or_default();
        let digest_hex = std::env::var("VEC_DIGEST").unwrap_or_default();
        if n_hex.is_empty() {
            return;
        }
        let n = rsa::BigUint::from_bytes_be(&hex::decode(&n_hex).unwrap());
        let pub_key = rsa::RsaPublicKey::new(n, rsa::BigUint::from(65537u64)).unwrap();
        let sig_bytes = hex::decode(&sig_hex).unwrap();
        let digest = hex::decode(&digest_hex).unwrap();
        // exercise the crate's manual PSS implementation (auth.rs)
        crate::auth::verify_pss_for_test::<Sha256>(&pub_key, &digest, &sig_bytes)
            .unwrap_or_else(|e| panic!("PSS verify failed: {}", e));
        println!("PSS VERIFY OK");
    }
}
