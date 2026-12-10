// Differential test: verify a reference-generated PKCS1v15 SHA256 signature.
#![allow(clippy::op_ref, clippy::manual_div_ceil, clippy::needless_borrows_for_generic_args)]
#[cfg(test)]
mod tests {
    use rsa::BigUint;

    #[test]
    fn verify_go_signature() {
        let n_hex = std::env::var("VEC_N").unwrap_or_default();
        let e_hex = std::env::var("VEC_E").unwrap_or_default();
        let digest_hex = std::env::var("VEC_DIGEST").unwrap_or_default();
        let sig_hex = std::env::var("VEC_SIG").unwrap_or_default();
        if n_hex.is_empty() {
            return; // run with env vars set by the driver script
        }
        let n = BigUint::from_bytes_be(&hex::decode(&n_hex).unwrap());
        let e = BigUint::from_bytes_be(&hex::decode(&format!("0{}", e_hex)).unwrap_or_else(|_| hex::decode(&e_hex).unwrap()));
        let digest = hex::decode(&digest_hex).unwrap();
        let sig = hex::decode(&sig_hex).unwrap();

        // replicate verify_pkcs1v15_digest_info logic
        let s = BigUint::from_bytes_be(&sig);
        assert!(&s < &n, "sig >= n");
        let m = s.modpow(&e, &n);
        let k = (n.bits() + 7) / 8;
        let m_bytes = m.to_bytes_be();
        assert!(m_bytes.len() <= k, "em too long");
        let mut em = vec![0u8; k - m_bytes.len()];
        em.extend_from_slice(&m_bytes);
        println!("em len {} first bytes {}", em.len(), hex::encode(&em[..8.min(em.len())]));

        // the original PKCS1v15 SHA256 DigestInfo:
        let prefix: &[u8] = &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let mut digest_info = prefix.to_vec();
        digest_info.extend_from_slice(&digest);

        assert_eq!(em[0], 0x00, "em[0]");
        assert_eq!(em[1], 0x01, "em[1]");
        let ps_end = em.len() - digest_info.len() - 1;
        assert_eq!(em[ps_end], 0x00, "em[ps_end]={:02x}", em[ps_end]);
        for &b in &em[2..ps_end] {
            assert_eq!(b, 0xff, "PS byte {:02x}", b);
        }
        assert_eq!(&em[ps_end + 1..], &digest_info[..], "digest info mismatch");
    }
}
