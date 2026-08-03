// cetuspqccore/src/lib.rs
// Safe Rust wrapper for cetuspqccore

// Modules
pub mod common;
pub mod error;
pub mod kem;
pub mod sig;
pub mod keys;
pub mod ca;
pub mod tls;
pub mod logging;

// Re-exports
pub use common::{cstr, from_c_result, ptr_nonnull, CETUS_OK};
pub use error::{CetusError, Result};
pub use kem::{HybridKem, HybridKemHandle, KemAlgorithm, ClassicalKemAlgorithm};
pub use sig::{HybridSig, HybridSigHandle, SigAlgorithm, ClassicalSigAlgorithm};
pub use keys::{KeyManager, KeyRotationConfig, KeyManagerHandle};
pub use ca::{HybridCa, CaConfig, Certificate, HybridCaHandle};
pub use tls::{TlsContext, TlsProfile, TlsProfileType};
pub use logging::{init_logging, log_info, log_error};

// Sys re-export for advanced users - use the correct crate name (cetuspqccore_sys)
pub mod sys {
    pub use cetuspqccore_sys::*;
}

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Initialize the library (must be called before any other function)
pub fn init() -> Result<()> {
    unsafe {
        crate::sys::cetuspqc_version();
    }
    Ok(())
}

/// Prelude for common imports
pub mod prelude {
    pub use crate::{CetusError, Result, init};
    pub use crate::kem::{HybridKem, HybridKemHandle, KemAlgorithm, ClassicalKemAlgorithm};
    pub use crate::sig::{HybridSig, HybridSigHandle, SigAlgorithm, ClassicalSigAlgorithm};
    pub use crate::keys::{KeyManager, KeyRotationConfig, KeyManagerHandle};
    pub use crate::ca::{HybridCa, CaConfig, Certificate, HybridCaHandle};
    pub use crate::tls::{TlsContext, TlsProfile, TlsProfileType};
    pub use crate::logging::{init_logging, log_info, log_error};
    pub use crate::sys::*;
}
