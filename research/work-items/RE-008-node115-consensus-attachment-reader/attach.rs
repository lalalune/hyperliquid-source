#![forbid(unsafe_code)]
use bincode_fork::*;
use std::sync::Arc;
type D<'a> = DecoderImpl<SliceReader<'a>, Configuration>;
type Callback = fn(&mut D<'_>) -> Result<u8, DecodeError>;
#[inline(never)]
pub fn byte(d: &mut D<'_>) -> Result<u8, DecodeError> {
    d.claim_bytes_read(1)?;
    let mut v = d.reader.slice.iter();
    let b = v
        .next()
        .copied()
        .ok_or(DecodeError::UnexpectedEnd { additional: 1 })?;
    d.reader.slice = v.as_slice();
    Ok(b)
}
mod blobs {
    use super::*;
    #[inline(never)]
    pub fn blob(d: &mut D<'_>, _callback: Callback) -> Result<Vec<u8>, DecodeError> {
        let n = u64::decode(d)? as usize;

        if d.config.limit().is_some() {
            d.claim_bytes_read(n)?;
        }
        payload(n, &mut d.reader)
    }
    #[inline(always)]
    fn payload(n: usize, r: &mut SliceReader) -> Result<Vec<u8>, DecodeError> {
        if n > r.slice.len() {
            return Err(DecodeError::InvalidBytesLength);
        }
        let mut out = vec![0; n];
        let (src, rest) = r.slice.split_at(n);
        out.copy_from_slice(src);
        r.slice = rest;
        Ok(out)
    }
}
use blobs::blob;
#[repr(C)]
pub struct Attachment(pub [u8; 32], pub Arc<Vec<u8>>);
#[inline(never)]
pub fn attach(d: &mut D<'_>) -> Result<Attachment, DecodeError> {
    Ok(Attachment(read_hash(d)?, read_blob(d)?))
}

#[inline(always)]
fn read_hash(d: &mut D) -> Result<[u8; 32], DecodeError> {
    Ok(decode_u8_array(d)?)
}
#[inline(always)]
fn read_blob(d: &mut D) -> Result<Arc<Vec<u8>>, DecodeError> {
    Ok(Arc::new(blob(d, byte)?))
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box((attach as *const (), blob as *const (), byte as *const ()));
}

#[cfg(test)]
mod cases;
