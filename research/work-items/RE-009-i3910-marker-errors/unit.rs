#![forbid(unsafe_code)]
use std::hint::black_box;

#[inline(never)]
fn show(value: &rmp::encode::ValueWriteError) -> String {
    format!("{value:?}")
}

#[inline(never)]
fn outer(error: &rmp_serde::encode::Error) -> String {
    format!("{:?}", *error)
}

#[inline(never)]
pub fn probe() -> (String, String) {
    let err = black_box(rmp::encode::ValueWriteError::InvalidMarkerWrite(
        std::io::Error::other("marker"),
    ));
    (show(&err), outer(&rmp_serde::encode::Error::InvalidValueWrite(err)))
}
