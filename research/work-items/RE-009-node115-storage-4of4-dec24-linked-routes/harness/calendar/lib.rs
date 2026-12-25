#![forbid(unsafe_code)]
//! UTC adapter and imports for the private unlink helper in daily_liner.rs.
use chrono::{DateTime, Utc};
use node115_base::{build_mode, daily_liner::is_file, limited_display};
use std::fs;

#[inline(never)]
pub fn calendar_hour(now: &DateTime<Utc>) -> u8 {
    node115_base::time::calendar_hour(&now.naive_utc())
}

#[inline(never)]
pub fn remove_file_if_exists(path: &str) -> anyhow::Result<bool> {
    let present = is_file(path);
    if present {
        if let Err(error) = fs::remove_file(path) {
            let _ = crate::build_mode::cached_arguments();
            if is_file(path) {
                // #115 passes the diagnostic to the 10,000-byte formatter at 0x14ce760.
                let message = crate::limited_display::LimitedDisplay(format_args!(
                    "remove_file_if_exists {path}: {error}"
                ));
                return Err(anyhow::Error::msg(format!("{message}")));
            }
        }
    }
    Ok(present)
}

/// Taking the address keeps the drop of the error a function of its own.
#[inline(never)]
pub fn error_drop() -> *const () {
    std::ptr::drop_in_place::<std::io::Error> as *const ()
}
