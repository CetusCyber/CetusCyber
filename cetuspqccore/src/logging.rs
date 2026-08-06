// cetuspqccore/src/logging.rs
// Logging safe wrapper

use crate::common::*;
use cetuspqccore_sys::*;

/// Initialize logging
pub fn init_logging() -> Result<()> {
    unsafe {
        cetus_log_info(
            cstr("INIT")?.as_ptr(),
            cstr("Logging initialized")?.as_ptr(),
        );
    }
    Ok(())
}

/// Log info message
pub fn log_info(module: &str, message: &str) -> Result<()> {
    let module_c = cstr(module)?;
    let msg_c = cstr(message)?;
    
    unsafe {
        cetus_log_info(module_c.as_ptr(), msg_c.as_ptr());
    }
    Ok(())
}

/// Log error message
pub fn log_error(module: &str, message: &str) -> Result<()> {
    let module_c = cstr(module)?;
    let msg_c = cstr(message)?;
    
    unsafe {
        cetus_log_error(module_c.as_ptr(), msg_c.as_ptr());
    }
    Ok(())
}
