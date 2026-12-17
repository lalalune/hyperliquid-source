//! JSON numeric token for the #115 collector at 0x56187a0.
use alloc::vec::Vec;

pub struct Sink<'a>(pub &'a mut Vec<u8>);

/// The vector sink has no normal write error. Zero models the success word.
pub fn append(value: &f64, sink: &mut Sink<'_>) -> usize {
    let out = &mut *sink.0;
    if value.is_finite() {
        out.extend_from_slice(zmij::Buffer::new().format_finite(*value).as_bytes());
    } else {
        out.extend_from_slice(b"null");
    }
    0
}
