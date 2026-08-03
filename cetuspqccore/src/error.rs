// cetuspqccore/src/error.rs
// Error handling for cetuspqccore

use std::fmt;
use thiserror::Error;

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CetusError {
    #[error("Success")]
    Ok = 0,
    #[error("Invalid parameter")]
    InvalidParameter = -1,
    #[error("Memory allocation failed")]
    Memory = -2,
    #[error("Cryptographic operation failed")]
    Crypto = -3,
    #[error("Not found")]
    NotFound = -4,
    #[error("Invalid state")]
    InvalidState = -5,
    #[error("Buffer too small")]
    BufferTooSmall = -6,
    #[error("Unsupported algorithm")]
    UnsupportedAlgorithm = -7,
    #[error("Expired")]
    Expired = -8,
    #[error("Certificate verification failed")]
    CertVerify = -9,
    #[error("CA policy violation")]
    CaPolicy = -10,
    #[error("Key rotation failed")]
    KeyRotation = -11,
    #[error("TLS error")]
    Tls = -12,
    #[error("Internal error")]
    Internal = -100,
}

impl CetusError {
    pub fn from_code(code: i32) -> Self {
        match code {
            0 => CetusError::Ok,
            -1 => CetusError::InvalidParameter,
            -2 => CetusError::Memory,
            -3 => CetusError::Crypto,
            -4 => CetusError::NotFound,
            -5 => CetusError::InvalidState,
            -6 => CetusError::BufferTooSmall,
            -7 => CetusError::UnsupportedAlgorithm,
            -8 => CetusError::Expired,
            -9 => CetusError::CertVerify,
            -10 => CetusError::CaPolicy,
            -11 => CetusError::KeyRotation,
            -12 => CetusError::Tls,
            _ => CetusError::Internal,
        }
    }
}

pub type Result<T> = std::result::Result<T, CetusError>;

/// Convert C result code to Rust Result
pub fn from_c_result(code: i32) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(CetusError::from_code(code))
    }
}
