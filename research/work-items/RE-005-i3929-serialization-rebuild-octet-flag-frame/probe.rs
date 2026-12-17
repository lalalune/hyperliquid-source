//! MIT. Independent input/layout candidate using the repository's established
//! MIT primitive comparison library. This is compiled, never executed.
#![forbid(unsafe_code)]
use bincode_fork::*;
#[repr(C)]
pub struct OctetFlag { pub octet: u8, pub flag: bool }
#[inline(never)]
pub fn octet_flag_frame(input: &OctetFlag, config: Configuration) -> Result<Vec<u8>, EncodeError> {
    let flag = input.flag;
    let mut encoder = EncoderImpl { writer: VecWriter { inner: Vec::with_capacity(3) }, config };
    encoder.writer.write(&[input.octet])?;
    if flag { 1u32.encode(&mut encoder)?; }
    else { 0u32.encode(&mut encoder)?; }
    encoder.writer.write(&[0])?;
    Ok(encoder.writer.inner)
}
