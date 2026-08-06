// cetuspqccore/src/tls.rs
// TLS safe wrapper

use crate::common::*;
use cetuspqccore_sys::*;

/// TLS profile types
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum TlsProfileType {
    #[default]
    Server,
    Client,
    Mutual,
}

impl TlsProfileType {
    pub fn as_str(&self) -> &'static str {
        match self {
            TlsProfileType::Server => "server",
            TlsProfileType::Client => "client",
            TlsProfileType::Mutual => "mutual",
        }
    }
}

/// TLS profile configuration
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsProfile {
    pub profile_type: TlsProfileType,
    pub hybrid_kem_groups: Vec<String>,
    pub hybrid_sig_algs: Vec<String>,
}

/// Opaque handle to TLS Context
pub struct TlsContextHandle {
    ptr: NonNull<c_void>,
}

unsafe impl Send for TlsContextHandle {}
unsafe impl Sync for TlsContextHandle {}

impl Drop for TlsContextHandle {
    fn drop(&mut self) {
        unsafe {
            cetus_tls_free(self.ptr.as_ptr());
        }
    }
}

/// TLS Context wrapper
pub struct TlsContext {
    handle: TlsContextHandle,
    profile: TlsProfile,
}

impl TlsContext {
    /// Create a new TLS context
    pub fn new(profile: TlsProfile) -> Result<Self> {
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let result = unsafe {
            cetus_tls_init(std::ptr::null_mut(), &mut ptr)
        };
        
        from_c_result(result)?;
        
        let handle = TlsContextHandle {
            ptr: NonNull::new(ptr).ok_or(CetusError::Memory)?,
        };
        
        Ok(TlsContext { handle, profile })
    }
    
    /// Run TLS self-test
    pub fn self_test() -> Result<()> {
        let result = unsafe { cetus_tls_self_test() };
        from_c_result(result)
    }
    
    /// Get the raw handle for FFI interop
    pub fn as_ptr(&self) -> *mut c_void {
        self.handle.ptr.as_ptr()
    }
}
