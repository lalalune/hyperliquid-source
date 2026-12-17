//! Decodes a byte vector with a specialized bulk read. The element
//! function is carried by the caller, unused in this specialization.
pub use bincode_fork::{Configuration, Decode, DecodeError, DecoderImpl, Reader, SliceReader};
pub type Input<'a> = DecoderImpl<SliceReader<'a>, Configuration>;
pub type Pair = (Box<[u8]>, Box<[u8]>);
pub type Read<'a, T> = fn(&mut Input<'a>) -> Result<T, DecodeError>;
#[inline(never)]
pub fn bytes<'a>(d: &mut Input<'a>, _f: Read<'a, u8>) -> Result<Vec<u8>, DecodeError> {
    let n = u64::decode(d)? as usize;
    d.claim_bytes_read(n)?;
    if d.reader.peek_read(n).is_none() {
        return Err(DecodeError::InvalidBytesLength);
    }
    let mut buf = vec![0; n];
    d.reader.read(&mut buf)?;
    Ok(buf)
}
