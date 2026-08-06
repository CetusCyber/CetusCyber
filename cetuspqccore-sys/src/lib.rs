// cetuspqccore-sys/src/lib.rs
// FFI bindings for cetuspqccore C library

#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

use libc::{c_int, c_uint, c_char, c_void};

// ====== Result & basic types ======
pub type cetus_result_t = c_int;
pub type cetus_log_level_t = c_uint;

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
        out_keypair: *mut *mut c_void,
    ) -> c_int;
    pub fn cetus_hybrid_kem_free(keypair: *mut c_void) -> c_int;
    pub fn cetus_hybrid_kem_encaps(
        public_key: *mut c_void,
        out_ciphertext: *mut *mut c_void,
        out_shared_secret: *mut *mut c_void,
    ) -> c_int;
    pub fn cetus_hybrid_kem_decaps(
        ciphertext: *mut c_void,
        secret_key: *mut c_void,
        out_shared_secret: *mut *mut c_void,
    ) -> c_int;
}

// ====== Hybrid Signature ======
extern "C" {
    pub fn cetus_hybrid_sig_generate(
        sig_alg: *const c_char,
        classical_alg: *const c_char,
        out_keypair: *mut *mut c_void,
    ) -> c_int;
    pub fn cetus_hybrid_sig_free(keypair: *mut c_void) -> c_int;
    pub fn cetus_hybrid_sig_sign(
        keypair: *mut c_void,
        msg: *const c_void,
        msg_len: c_uint,
        out_sig: *mut *mut c_void,
    ) -> c_int;
    pub fn cetus_hybrid_sig_verify(
        public_key: *mut c_void,
        msg: *const c_void,
        msg_len: c_uint,
        sig: *mut c_void,
    ) -> c_int;
}

// ====== Key Manager ======
extern "C" {
    pub fn cetus_key_manager_init(
        out_mgr: *mut *mut c_void,
        rotation_interval_sec: c_int,
    ) -> c_int;
    pub fn cetus_key_manager_free(mgr: *mut c_void) -> c_int;
    pub fn cetus_key_manager_add_key(
        mgr: *mut c_void, kem_keypair: *mut c_void, sig_keypair: *mut c_void,
    ) -> c_int;
    pub fn cetus_key_manager_rotate(mgr: *mut c_void) -> c_int;
    pub fn cetus_key_rotation_start(mgr: *mut c_void) -> c_int;
    pub fn cetus_key_rotation_stop(mgr: *mut c_void) -> c_int;
}

// ====== Hybrid CA ======
extern "C" {
    pub fn cetus_ca_init(
        config: *const c_void,
        out_ca: *mut *mut c_void,
    ) -> c_int;
    pub fn cetus_ca_free(ca: *mut c_void) -> c_int;
    pub fn cetus_ca_issue_cert(
        ca: *mut c_void,
        cn: *const c_char,
        ou: *const c_char,
        validity_days: c_int,
        out_cert: *mut *mut c_void,
    ) -> c_int;
    pub fn cetus_ca_export_cert_pem(cert: *mut c_void, path: *const c_char) -> c_int;
    pub fn cetus_ca_export_ca_pem(
        ca: *mut c_void, cert_path: *const c_char, key_path: *const c_char,
    ) -> c_int;
}

// ====== TLS Hooks ======
extern "C" {
    pub fn cetus_tls_init(profile: *mut c_void, out_ctx: *mut *mut c_void) -> c_int;
    pub fn cetus_tls_free(ctx: *mut c_void) -> c_int;
    pub fn cetus_tls_self_test() -> c_int;
}

// ====== Logging ======
extern "C" {
    pub fn cetus_log_info(module: *const c_char, fmt: *const c_char, ...);
    pub fn cetus_log_error(module: *const c_char, fmt: *const c_char, ...);
}
