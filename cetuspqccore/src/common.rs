// cetuspqccore/src/common.rs
// Shared imports and types for the safe wrapper crate

//! Common re-exports and type definitions to avoid duplication across modules.

pub use crate::error::{CetusError, Result};
pub use cetuspqccore_sys::cetus_result_t;
pub use std::ffi::{CStr, CString, c_void};
pub use std::os::raw::c_int;
pub use std::ptr::NonNull;

// Common constants
pub const CETUS_OK: cetus_result_t = 0;
pub const CETUS_ERR_INVALID_PARAM: cetus_result_t = -1;
pub const CETUS_ERR_MEMORY: cetus_result_t = -2;
pub const CETUS_ERR_CRYPTO: cetus_result_t = -3;
pub const CETUS_ERR_NOT_FOUND: cetus_result_t = -4;
pub const CETUS_ERR_INVALID_STATE: cetus_result_t = -5;
pub const CETUS_ERR_BUFFER_TOO_SMALL: cetus_result_t = -6;
pub const CETUS_ERR_UNSUPPORTED_ALG: cetus_result_t = -7;
pub const CETUS_ERR_EXPIRED: cetus_result_t = -8;
pub const CETUS_ERR_CERT_VERIFY: cetus_result_t = -9;
pub const CETUS_ERR_CA_POLICY: cetus_result_t = -10;
pub const CETUS_ERR_KEY_ROTATION: cetus_result_t = -11;
pub const CETUS_ERR_TLS: cetus_result_t = -12;
pub const CETUS_ERR_INTERNAL: cetus_result_t = -100;

/// Convert C result code to Rust Result
pub fn from_c_result(code: cetus_result_t) -> Result<()> {
    if code == CETUS_OK {
        Ok(())
    } else {
        Err(CetusError::from_code(code))
    }
}

/// Helper to create CString from &str
pub fn cstr(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| CetusError::InvalidParameter)
}

/// Helper to get raw pointer from NonNull
pub fn ptr_nonnull<T>(ptr: NonNull<T>) -> *mut T {
    ptr.as_ptr()
}
