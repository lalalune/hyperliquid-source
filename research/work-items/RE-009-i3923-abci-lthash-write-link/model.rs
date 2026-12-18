use rmp_serde::encode::Error;
pub type Status = Result<(), Error>;

#[no_mangle]
pub fn done() -> Status {
    Ok(())
}
#[no_mangle]
pub fn invalid_marker(e: std::io::Error) -> Status {
    Err(Error::InvalidValueWrite(
        rmp::encode::ValueWriteError::InvalidMarkerWrite(e),
    ))
}
#[no_mangle]
pub fn invalid_value(e: std::io::Error) -> Status {
    Err(Error::InvalidValueWrite(
        rmp::encode::ValueWriteError::InvalidDataWrite(e),
    ))
}
#[no_mangle]
pub fn unknown() -> Status {
    Err(Error::UnknownLength)
}
#[no_mangle]
pub fn invalid_model(text: &'static str) -> Status {
    Err(Error::InvalidDataModel(text))
}
#[no_mangle]
pub fn limit() -> Status {
    Err(Error::DepthLimitExceeded)
}
#[no_mangle]
pub fn syntax(text: String) -> Status {
    Err(Error::Syntax(text))
}
#[no_mangle]
pub fn finish(result: Status, buf: Vec<u8>) -> Vec<u8> {
    match result {
        Ok(()) => buf,
        Err(e) => {
            drop(buf);
            drop(e);
            Vec::new()
        }
    }
}
const _: () = assert!(std::mem::size_of::<Status>() == 24);
