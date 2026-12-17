//! Bounded wire projection of node #115 `0x58235d0..0x5823744`.
//!
//! The caller passes an octet at +0 and a flag at +1. The native helper writes
//! the octet, the flag as a u32 varint, and a final zero octet, allocating three
//! bytes up front. The final zero's application meaning is not established.
//! Only the standard configuration used by the observed caller is exposed.
use crate::{EncodeError, EncoderImpl, VecWriter, standard};

/// Encode the three-byte record observed at #115 `0x58235d0`.
///
/// This is a wire projection, not the native result ABI or allocator identity.
/// Invalid raw flag representations are outside the Rust bool input domain.
pub fn encode(octet: u8, flag: bool) -> Result<Vec<u8>, EncodeError> {
    let mut encoder = EncoderImpl::new(VecWriter::with_capacity(3), standard());
    encoder.write_u8(octet)?;
    encoder.write_u32(u32::from(flag))?;
    encoder.write_u8(0)?;
    Ok(encoder.into_writer().into_inner())
}
