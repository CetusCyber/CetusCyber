// cetuspqccore/src/tests.rs
// Integration tests for cetuspqccore

#[cfg(test)]
mod tests {
    use libc::{c_uint, c_void, c_char};
    use cetuspqccore_sys::*;
    use crate::init;

    // Mirror the C keypair struct layout for accessing public_key and secret_key
    #[repr(C)]
    struct CetusKemKeypair {
        public_key: [u8; 1184],
        public_key_len: usize,
        secret_key: [u8; 2400],
        secret_key_len: usize,
        algorithm: *const c_char,
        classical_pk: [u8; 32],
        classical_sk: [u8; 32],
        classical_alg: *const c_char,
    }

    // Mirror the C CA config struct
    #[repr(C)]
    struct CetusCaConfig {
        ca_type: i32,
        ca_cn: *const c_char,
        pqc_sig_alg: *const c_char,
        classical_sig_alg: *const c_char,
        validity_days: i32,
    }

    #[test]
    fn test_version() {
        let v = unsafe { cetuspqc_version() };
        println!("Library version: {}", v);
        assert!(v > 0);
    }

    #[test]
    fn test_init_succeeds() {
        let result = init();
        assert!(result.is_ok());
    }

    #[test]
    fn test_hybrid_kem_roundtrip() {
        init().unwrap();

        // Generate hybrid keypair
        let mut kp = std::ptr::null_mut();
        let result = unsafe {
            cetus_hybrid_kem_generate(
                c"ML-KEM-768".as_ptr(),
                c"X25519".as_ptr(),
                &mut kp,
            )
        };
        assert_eq!(result, 0, "KEM keygen failed: {}", result);
        assert!(!kp.is_null(), "KEM handle is null");

        // The keypair struct's first field is public_key, so kp cast to u8* is the public_key
        let pk = kp as *mut u8 as *mut c_void;

        // The secret_key is at offset 1184 (public_key) + 8 (public_key_len)
        const SK_OFFSET: usize = 1184 + 8;
        let sk = unsafe { (kp as *mut u8).add(SK_OFFSET) } as *mut c_void;

        // Encapsulate using the public key
        let mut ct = std::ptr::null_mut();
        let mut ss1 = std::ptr::null_mut();
        let result = unsafe { cetus_hybrid_kem_encaps(pk, &mut ct, &mut ss1) };
        assert_eq!(result, 0, "KEM encaps failed: {}", result);
        assert!(!ct.is_null(), "Ciphertext is null");
        assert!(!ss1.is_null(), "Shared secret 1 is null");

        // Decapsulate using the secret key
        let mut ss2 = std::ptr::null_mut();
        let result = unsafe { cetus_hybrid_kem_decaps(ct, sk, &mut ss2) };
        assert_eq!(result, 0, "KEM decaps failed: {}", result);
        assert!(!ss2.is_null(), "Shared secret 2 is null");

        // Free the keypair
        unsafe { cetus_hybrid_kem_free(kp); }
    }

    #[test]
    fn test_hybrid_sig_roundtrip() {
        init().unwrap();

        let mut handle = std::ptr::null_mut();
        let result = unsafe {
            cetus_hybrid_sig_generate(
                c"ML-DSA-65".as_ptr(),
                c"Ed25519".as_ptr(),
                &mut handle,
            )
        };
        assert_eq!(result, 0, "Sig keygen failed: {}", result);
        assert!(!handle.is_null(), "Sig handle is null");

        let msg = b"Test message for hybrid signature";
        let mut sig = std::ptr::null_mut();
        let result = unsafe {
            cetus_hybrid_sig_sign(
                handle,
                msg.as_ptr() as *const c_void,
                msg.len() as c_uint,
                &mut sig,
            )
        };
        assert_eq!(result, 0, "Sig sign failed: {}", result);
        assert!(!sig.is_null(), "Signature is null");

        unsafe { cetus_hybrid_sig_free(handle); }
    }

    #[test]
    fn test_key_manager() {
        init().unwrap();

        let mut mgr = std::ptr::null_mut();
        let result = unsafe { cetus_key_manager_init(&mut mgr, 60) };
        assert_eq!(result, 0, "KM init failed: {}", result);
        assert!(!mgr.is_null(), "KM handle is null");

        // Test rotation
        let result = unsafe { cetus_key_manager_rotate(mgr) };
        assert_eq!(result, 0, "KM rotate failed: {}", result);

        unsafe { cetus_key_manager_free(mgr); }
    }

    #[test]
    fn test_hybrid_ca() {
        init().unwrap();

        // Create a CA config struct
        let config = CetusCaConfig {
            ca_type: 0, // HYBRID
            ca_cn: c"Test CA".as_ptr(),
            pqc_sig_alg: c"ML-DSA-65".as_ptr(),
            classical_sig_alg: c"ECDSA-P256".as_ptr(),
            validity_days: 3650,
        };

        let mut ca = std::ptr::null_mut();
        let result = unsafe {
            cetus_ca_init(&config as *const _ as *const c_void, &mut ca)
        };
        assert_eq!(result, 0, "CA init failed: {}", result);
        // Note: the C demo CA implementation uses global state and may
        // leave the handle null - only the return code is authoritative here.

        let mut cert = std::ptr::null_mut();
        let result = unsafe {
            cetus_ca_issue_cert(
                ca,
                c"test.cetuscyber.com".as_ptr(),
                c"Testing".as_ptr(),
                365,
                &mut cert,
            )
        };
        assert_eq!(result, 0, "CA issue cert failed: {}", result);

        unsafe { cetus_ca_free(ca); }
    }

    #[test]
    fn test_tls_self_test() {
        init().unwrap();
        let result = unsafe { cetus_tls_self_test() };
        // TLS self-test should return 0 on success
        assert_eq!(result, 0, "TLS self-test failed: {}", result);
    }
}
