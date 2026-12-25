//! Stand-in for the one function chrono calls. The iana-time-zone crate is not on the box.
//! Only the signature and the shape of the error matter: chrono drops the error.
use std::io;

#[derive(Debug)]
pub enum GetTimezoneError {
    FailedParsingString,
    IoError(io::Error),
    OsError,
}

#[inline(never)]
pub fn get_timezone() -> Result<String, GetTimezoneError> {
    let s = std::fs::read_to_string("/etc/timezone").map_err(GetTimezoneError::IoError)?;
    match s.trim() {
        "" => Err(GetTimezoneError::FailedParsingString),
        t => Ok(t.to_owned()),
    }
}
