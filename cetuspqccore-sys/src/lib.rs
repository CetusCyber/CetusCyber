// cetuspqccore-sys/src/lib.rs
// Hand-written FFI bindings for cetuspqccore C library
// Clean, minimal, stable interface

#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

pub mod ffi {
    use libc::{c_int, c_uint, c_ulong, c_char, c_void};

    // ====== Result & basic types ======
    pub type cetus_result_t = c_int;
    pub type cetus_log_level_t = c_uint;
    pub type time_t = c_ulong;

    // ====== Opaque handles ======
    pub type cetus_kem_keypair_t = *mut c_void;
    pub type cetus_kem_public_t = *mut c_void;
    pub type cetus_kem_secret_t = *mut c_void;
    pub type cetus_kem_ciphertext_t = *mut c_void;
    pub type cetus_kem_shared_secret_t = *mut c_void;

    pub type cetus_sig_keypair_t = *mut c_void;
    pub type cetus_sig_public_t = *mut c_void;
    pub type cetus_sig_secret_t = *mut c_void;
    pub type cetus_sig_signature_t = *mut c_void;

    pub type cetus_key_manager_t = *mut c_void;
    pub type cetus_ca_t = *mut c_void;
    pub type cetus_cert_t = *mut c_void;
    pub type cetus_tls_ctx_t = *mut c_void;
    pub type cetus_tls_profile_t = *mut c_void;

    // ====== Core version ======
    extern "C" {
        pub fn cetuspqc_version() -> c_uint;
    }

    // ====== Hybrid KEM ======
    extern "C" {
        pub fn cetus_hybrid_kem_generate(
            kem_alg: *const c_char,
            classical_alg: *const c_char,
            out_keypair: *mut cetus_kem_keypair_t,
        ) -> cetus_result_t;

        pub fn cetus_hybrid_kem_free(
            keypair: cetus_kem_keypair_t,
        ) -> cetus_result_t;

        pub fn cetus_hybrid_kem_encaps(
            public_key: cetus_kem_public_t,
            out_ciphertext: *mut cetus_kem_ciphertext_t,
            out_shared_secret: *mut cetus_kem_shared_secret_t,
        ) -> cetus_result_t;

        pub fn cetus_hybrid_kem_decaps(
            ciphertext: cetus_kem_ciphertext_t,
            secret_key: cetus_kem_secret_t,
            out_shared_secret: *mut cetus_kem_shared_secret_t,
        ) -> cetus_result_t;
    }

    // ====== Hybrid Signature ======
    extern "C" {
        pub fn cetus_hybrid_sig_generate(
            sig_alg: *const c_char,
            classical_alg: *const c_char,
            out_keypair: *mut cetus_sig_keypair_t,
        ) -> cetus_result_t;

        pub fn cetus_hybrid_sig_free(
            keypair: cetus_sig_keypair_t,
        ) -> cetus_result_t;

        pub fn cetus_hybrid_sig_sign(
            keypair: cetus_sig_keypair_t,
            msg: *const c_void,
            msg_len: c_uint,
            out_sig: *mut cetus_sig_signature_t,
        ) -> cetus_result_t;

        pub fn cetus_hybrid_sig_verify(
            public_key: cetus_sig_public_t,
            msg: *const c_void,
            msg_len: c_uint,
            sig: cetus_sig_signature_t,
        ) -> cetus_result_t;
    }

    // ====== Key Manager & Rotation ======
    extern "C" {
        pub fn cetus_key_manager_init(
            out_mgr: *mut cetus_key_manager_t,
            rotation_interval_sec: c_int,
        ) -> cetus_result_t;

        pub fn cetus_key_manager_free(
            mgr: cetus_key_manager_t,
        ) -> cetus_result_t;

        pub fn cetus_key_manager_add_key(
            mgr: cetus_key_manager_t,
            kem_keypair: cetus_kem_keypair_t,
            sig_keypair: cetus_sig_keypair_t,
        ) -> cetus_result_t;

        pub fn cetus_key_manager_rotate(
            mgr: cetus_key_manager_t,
        ) -> cetus_result_t;

        pub fn cetus_key_rotation_start(
            mgr: cetus_key_manager_t,
        ) -> cetus_result_t;

        pub fn cetus_key_rotation_stop(
            mgr: cetus_key_manager_t,
        ) -> cetus_result_t;
    }

    // ====== Hybrid CA ======
    extern "C" {
        pub fn cetus_ca_init(
            config: *const c_void,
            out_ca: *mut cetus_ca_t,
        ) -> cetus_result_t;

        pub fn cetus_ca_free(
            ca: cetus_ca_t,
        ) -> cetus_result_t;

        pub fn cetus_ca_issue_cert(
            ca: cetus_ca_t,
            cn: *const c_char,
            ou: *const c_char,
            validity_days: c_int,
            out_cert: *mut cetus_cert_t,
        ) -> cetus_result_t;

        pub fn cetus_ca_export_cert_pem(
            cert: cetus_cert_t,
            path: *const c_char,
        ) -> cetus_result_t;

        pub fn cetus_ca_export_ca_pem(
            ca: cetus_ca_t,
            cert_path: *const c_char,
            key_path: *const c_char,
        ) -> cetus_result_t;
    }

    // ====== TLS Hooks ======
    extern "C" {
        pub fn cetus_tls_init(
            profile: cetus_tls_profile_t,
            out_ctx: *mut cetus_tls_ctx_t,
        ) -> cetus_result_t;

        pub fn cetus_tls_free(
            ctx: cetus_tls_ctx_t,
        ) -> cetus_result_t;

        pub fn cetus_tls_self_test() -> cetus_result_t;
    }

    // ====== Logging ======
    extern "C" {
        pub fn cetus_log_info(
            module: *const c_char,
            fmt: *const c_char,
            ...
        );

        pub fn cetus_log_error(
            module: *const c_char,
            fmt: *const c_char,
            ...
        );
    }
}

// Re-export ffi at crate root for easy access
pub use ffi::*;
