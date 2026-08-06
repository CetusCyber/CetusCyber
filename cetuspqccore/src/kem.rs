// cetuspqccore/src/kem.rs
// Hybrid KEM safe wrapper

use crate::common::*;
use cetuspqccore_sys::*;

/// Hybrid KEM algorithms
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum KemAlgorithm {
    #[default]
    MlKem512,
    MlKem768,
    MlKem1024,
    Hqc128,
    Hqc192,
    Hqc256,
}

impl KemAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            KemAlgorithm::MlKem512 => "ML-KEM-512",
            KemAlgorithm::MlKem768 => "ML-KEM-768",
            KemAlgorithm::MlKem1024 => "ML-KEM-1024",
            KemAlgorithm::Hqc128 => "HQC-128",
            KemAlgorithm::Hqc192 => "HQC-192",
            KemAlgorithm::Hqc256 => "HQC-256",
        }
    }
}

/// Classical KEM algorithms
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum ClassicalKemAlgorithm {
    #[default]
    X25519,
    X448,
    Secp256r1,
    Secp384r1,
}

impl ClassicalKemAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClassicalKemAlgorithm::X25519 => "X25519",
            ClassicalKemAlgorithm::X448 => "X448",
            ClassicalKemAlgorithm::Secp256r1 => "secp256r1",
            ClassicalKemAlgorithm::Secp384r1 => "secp384r1",
        }
    }
}

/// Opaque handle to a Hybrid KEM keypair
pub struct HybridKemHandle {
    ptr: NonNull<c_void>,
}

unsafe impl Send for HybridKemHandle {}
unsafe impl Sync for HybridKemHandle {}

impl Drop for HybridKemHandle {
    fn drop(&mut self) {
        unsafe {
            cetus_hybrid_kem_free(self.ptr.as_ptr());
        }
    }
}

/// Hybrid KEM keypair wrapper
pub struct HybridKem {
    handle: HybridKemHandle,
}

impl HybridKem {
    /// Generate a new hybrid KEM keypair
    pub fn generate(kem_alg: KemAlgorithm, classical_alg: ClassicalKemAlgorithm) -> Result<Self> {
        let kem_alg_c = cstr(kem_alg.as_str())?;
        let classical_alg_c = cstr(classical_alg.as_str())?;
        
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let result = unsafe {
            cetus_hybrid_kem_generate(
                kem_alg_c.as_ptr(),
                classical_alg_c.as_ptr(),
                &mut ptr,
            )
        };
        
        from_c_result(result)?;
        
        let handle = HybridKemHandle {
            ptr: NonNull::new(ptr).ok_or(CetusError::Memory)?,
        };
        
        Ok(HybridKem { handle })
    }
    
    /// Encapsulate a shared secret using the public key
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut ciphertext_ptr: *mut c_void = std::ptr::null_mut();
        let mut shared_secret_ptr: *mut c_void = std::ptr::null_mut();
        
        let result = unsafe {
            cetus_hybrid_kem_encaps(
                self.handle.ptr.as_ptr(),
                &mut ciphertext_ptr,
                &mut shared_secret_ptr,
            )
        };
        
        from_c_result(result)?;
        
        // TODO: Extract actual bytes from opaque pointers
        // For now, return placeholder
        Ok((vec![], vec![]))
    }
    
    /// Decapsulate a shared secret using the secret key
    pub fn decapsulate(&self, _ciphertext: &[u8]) -> Result<Vec<u8>> {
        // TODO: Implement decapsulation
        Ok(vec![])
    }
    
    /// Get the raw handle for FFI interop
    pub fn as_ptr(&self) -> *mut c_void {
        self.handle.ptr.as_ptr()
    }
}
