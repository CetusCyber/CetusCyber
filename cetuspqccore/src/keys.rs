// cetuspqccore/src/keys.rs
// Key Manager and Rotation safe wrapper

use crate::common::*;
use cetuspqccore_sys::*;

/// Key rotation configuration
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotationConfig {
    pub rotation_interval_sec: u32,
    pub max_key_history: usize,
}

impl Default for KeyRotationConfig {
    fn default() -> Self {
        Self {
            rotation_interval_sec: 300,  // 5 minutes
            max_key_history: 10,
        }
    }
}

/// Opaque handle to Key Manager
pub struct KeyManagerHandle {
    ptr: NonNull<c_void>,
}

unsafe impl Send for KeyManagerHandle {}
unsafe impl Sync for KeyManagerHandle {}

impl Drop for KeyManagerHandle {
    fn drop(&mut self) {
        unsafe {
            cetus_key_manager_free(self.ptr.as_ptr());
        }
    }
}

/// Key Manager wrapper
pub struct KeyManager {
    handle: KeyManagerHandle,
    config: KeyRotationConfig,
}

impl KeyManager {
    /// Create a new key manager
    pub fn new(config: KeyRotationConfig) -> Result<Self> {
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let result = unsafe {
            cetus_key_manager_init(&mut ptr, config.rotation_interval_sec as i32)
        };
        
        from_c_result(result)?;
        
        let handle = KeyManagerHandle {
            ptr: NonNull::new(ptr).ok_or(CetusError::Memory)?,
        };
        
        Ok(KeyManager { handle, config })
    }
    
    /// Add a KEM and SIG keypair to the manager
    pub fn add_keypair(&mut self, kem: &HybridKem, sig: &HybridSig) -> Result<()> {
        let result = unsafe {
            cetus_key_manager_add_key(
                self.handle.ptr.as_ptr(),
                kem.as_ptr(),
                sig.as_ptr(),
            )
        };
        
        from_c_result(result)
    }
    
    /// Manually trigger key rotation
    pub fn rotate(&mut self) -> Result<()> {
        let result = unsafe {
            cetus_key_manager_rotate(self.handle.ptr.as_ptr())
        };
        
        from_c_result(result)
    }
    
    /// Start automatic background key rotation
    pub fn start_rotation(&mut self) -> Result<()> {
        let result = unsafe {
            cetus_key_rotation_start(self.handle.ptr.as_ptr())
        };
        
        from_c_result(result)
    }
    
    /// Stop automatic background key rotation
    pub fn stop_rotation(&mut self) -> Result<()> {
        let result = unsafe {
            cetus_key_rotation_stop(self.handle.ptr.as_ptr())
        };
        
        from_c_result(result)
    }
    
    /// Get the raw handle for FFI interop
    pub fn as_ptr(&self) -> *mut c_void {
        self.handle.ptr.as_ptr()
    }
}

// Re-export HybridKem and HybridSig for use in this module
use crate::kem::HybridKem;
use crate::sig::HybridSig;
