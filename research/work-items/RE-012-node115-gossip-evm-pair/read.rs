//! #115 EVM row projection. The two temporary buffers lose spare capacity
//! before the result takes ownership. implicit_shrink retains the comparison
//! without the explicit pre-conversion check.
pub use bytes::*;
#[inline(never)]
pub fn pair(d: &mut Input<'_>) -> Result<Pair, DecodeError> {
    Ok((field(d)?, field(d)?))
}
#[inline(always)]
fn field(d: &mut Input<'_>) -> Result<Box<[u8]>, DecodeError> {
    match bytes(d, u8::decode) {
        Ok(mut v) => {
            if !cfg!(implicit_shrink) && v.len() < v.capacity() {
                v.shrink_to_fit();
            }
            Ok(v.into_boxed_slice())
        }
        Err(e) => Err(e),
    }
}
#[inline(never)]
pub fn rows<'a>(d: &mut Input<'a>, f: Read<'a, Pair>) -> Result<Vec<Pair>, DecodeError> {
    let n = u64::decode(d)? as usize;
    let width = std::mem::size_of::<Pair>();
    if d.config.limit().is_some() {
        d.claim_bytes_read(n.checked_mul(width).ok_or(DecodeError::LimitExceeded)?)?;
    }
    let mut out = Vec::with_capacity(n.min(1048576 / width));
    for _ in 0..n {
        if d.config.limit().is_some() {
            d.bytes_read -= width;
        }
        out.push(f(d)?);
    }
    Ok(out)
}
