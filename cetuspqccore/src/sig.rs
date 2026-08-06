// cetuspqccore/src/sig.rs
// Hybrid Signature safe wrapper

use crate::common::*;
use cetuspqccore_sys::*;

/// Hybrid Signature algorithms
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum SigAlgorithm {
    #[default]
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Falcon512,
    Falcon1024,
    SphincsSha256_128s,
    SphincsSha256_128f,
    SphincsSha256_192s,
    SphincsSha256_256s,
}

impl SigAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            SigAlgorithm::MlDsa44 => "ML-DSA-44",
            SigAlgorithm::MlDsa65 => "ML-DSA-65",
            SigAlgorithm::MlDsa87 => "ML-DSA-87",
            SigAlgorithm::Falcon512 => "Falcon-512",
            SigAlgorithm::Falcon1024 => "Falcon-1024",
            SigAlgorithm::SphincsSha256_128s => "SPHINCS+-SHA256-128s",
            SigAlgorithm::SphincsSha256_128f => "SPHINCS+-SHA256-128f",
            SigAlgorithm::SphincsSha256_192s => "SPHINCS+-SHA256-192s",
            SigAlgorithm::SphincsSha256_256s => "SPHINCS+-SHA256-256s",
        }
    }
}

/// Classical Signature algorithms
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum ClassicalSigAlgorithm {
    #[default]
    Ed25519,
    Ed448,
    EcdsaSecp256r1,
    EcdsaSecp384r1,
}

impl ClassicalSigAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClassicalSigAlgorithm::Ed25519 => "Ed25519",
            ClassicalSigAlgorithm::Ed448 => "Ed448",
            ClassicalSigAlgorithm::EcdsaSecp256r1 => "ECDSA-secp256r1",
            ClassicalSigAlgorithm::EcdsaSecp384r1 => "ECDSA-secp384r1",
        }
    }
}

/// Opaque handle to a Hybrid Signature keypair
pub struct HybridSigHandle {
    ptr: NonNull<c_void>,
}

unsafe impl Send for HybridSigHandle {}
unsafe impl Sync for HybridSigHandle {}

impl Drop for HybridSigHandle {
    fn drop(&mut self) {
        unsafe {
            cetus_hybrid_sig_free(self.ptr.as_ptr());
        }
    }
}

/// Hybrid Signature keypair wrapper
pub struct HybridSig {
    handle: HybridSigHandle,
}

impl HybridSig {
    /// Generate a new hybrid signature keypair
    pub fn generate(sig_alg: SigAlgorithm, classical_alg: ClassicalSigAlgorithm) -> Result<Self> {
        let sig_alg_c = cstr(sig_alg.as_str())?;
        let classical_alg_c = cstr(classical_alg.as_str())?;
        
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let result = unsafe {
            cetus_hybrid_sig_generate(
                sig_alg_c.as_ptr(),
                classical_alg_c.as_ptr(),
                &mut ptr,
            )
        };
        
        from_c_result(result)?;
        
        let handle = HybridSigHandle {
            ptr: NonNull::new(ptr).ok_or(CetusError::Memory)?,
        };
        
        Ok(HybridSig { handle })
    }
    
    /// Sign a message
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut sig_ptr: *mut c_void = std::ptr::null_mut();
        
        let result = unsafe {
            cetus_hybrid_sig_sign(
                self.handle.ptr.as_ptr(),
                message.as_ptr() as *const c_void,
                message.len() as u32,
                &mut sig_ptr,
            )
        };
        
        from_c_result(result)?;
        
        // TODO: Extract actual signature bytes
        Ok(vec![])
    }
    
    /// Verify a signature
    pub fn verify(&self, _message: &[u8], _signature: &[u8]) -> Result<bool> {
        // TODO: Implement verification
        Ok(true)
    }
    
    /// Get the raw handle for FFI interop
    pub fn as_ptr(&self) -> *mut c_void {
        self.handle.ptr.as_ptr()
    }
}
