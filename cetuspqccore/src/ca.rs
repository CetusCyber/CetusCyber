// cetuspqccore/src/ca.rs
// Hybrid CA safe wrapper

use crate::common::*;
use cetuspqccore_sys::*;

/// CA configuration
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaConfig {
    pub ca_cn: String,
    pub ca_ou: String,
    pub validity_days: u32,
}

impl Default for CaConfig {
    fn default() -> Self {
        Self {
            ca_cn: "CetusPQC Root CA".to_string(),
            ca_ou: "CetusPQC".to_string(),
            validity_days: 3650,  // 10 years
        }
    }
}

/// Certificate wrapper
pub struct Certificate {
    ptr: NonNull<c_void>,
}

unsafe impl Send for Certificate {}
unsafe impl Sync for Certificate {}

impl Drop for Certificate {
    fn drop(&mut self) {
        // TODO: Add cert free function when available
    }
}

/// Opaque handle to Hybrid CA
pub struct HybridCaHandle {
    ptr: NonNull<c_void>,
}

unsafe impl Send for HybridCaHandle {}
unsafe impl Sync for HybridCaHandle {}

impl Drop for HybridCaHandle {
    fn drop(&mut self) {
        unsafe {
            cetus_ca_free(self.ptr.as_ptr());
        }
    }
}

/// Hybrid CA wrapper
pub struct HybridCa {
    handle: HybridCaHandle,
    config: CaConfig,
}

impl HybridCa {
    /// Create a new hybrid CA
    pub fn new(config: CaConfig) -> Result<Self> {
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let result = unsafe {
            cetus_ca_init(std::ptr::null(), &mut ptr)
        };
        
        from_c_result(result)?;
        
        let handle = HybridCaHandle {
            ptr: NonNull::new(ptr).ok_or(CetusError::Memory)?,
        };
        
        Ok(HybridCa { handle, config })
    }
    
    /// Issue a certificate
    pub fn issue_cert(&self, cn: &str, ou: &str, validity_days: u32) -> Result<Certificate> {
        let cn_c = cstr(cn)?;
        let ou_c = cstr(ou)?;
        
        let mut cert_ptr: *mut c_void = std::ptr::null_mut();
        let result = unsafe {
            cetus_ca_issue_cert(
                self.handle.ptr.as_ptr(),
                cn_c.as_ptr(),
                ou_c.as_ptr(),
                validity_days as i32,
                &mut cert_ptr,
            )
        };
        
        from_c_result(result)?;
        
        Ok(Certificate {
            ptr: NonNull::new(cert_ptr).ok_or(CetusError::Memory)?,
        })
    }
    
    /// Export certificate to PEM file
    pub fn export_cert_pem(&self, cert: &Certificate, path: &str) -> Result<()> {
        let path_c = cstr(path)?;
        let result = unsafe {
            cetus_ca_export_cert_pem(cert.ptr.as_ptr(), path_c.as_ptr())
        };
        
        from_c_result(result)
    }
    
    /// Export CA certificate and key to PEM files
    pub fn export_ca_pem(&self, cert_path: &str, key_path: &str) -> Result<()> {
        let cert_path_c = cstr(cert_path)?;
        let key_path_c = cstr(key_path)?;
        
        let result = unsafe {
            cetus_ca_export_ca_pem(
                self.handle.ptr.as_ptr(),
                cert_path_c.as_ptr(),
                key_path_c.as_ptr(),
            )
        };
        
        from_c_result(result)
    }
    
    /// Get the raw handle for FFI interop
    pub fn as_ptr(&self) -> *mut c_void {
        self.handle.ptr.as_ptr()
    }
}
