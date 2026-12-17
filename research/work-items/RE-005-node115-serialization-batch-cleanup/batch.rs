//! Node #115 0x5b569b0: header, then a length-prefixed slice of `Arc<Vec<u8>>`, counted through `RefSizer`.
use size_model::*;
use std::hint::black_box;
use std::sync::Arc;

/// Stand-in for the header encoder 0x5829040; only its call interface is modelled.
pub struct HeaderFields(pub [u64; 48]);
extern "Rust" {
    fn encode_header(h: &HeaderFields, e: &mut RefSizer<'_>) -> Res;
}
impl HeaderFields {
    #[inline(never)]
    fn encode(&self, e: &mut RefSizer<'_>) -> Res {
        // ABI-only dependency. This object is never linked or executed.
        unsafe { encode_header(self, e) }
    }
}
pub struct Header(pub HeaderFields);
impl Header {
    fn encode(&self, e: &mut RefSizer<'_>) -> Res {
        self.0.encode(e)?;
        Ok(())
    }
}

#[repr(C)]
pub struct Items<'a>(pub &'a [Arc<Vec<u8>>]);
impl Encode for Items<'_> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        let items = self.0;
        varint_u64(e.writer(), items.len() as u64)?;
        for item in items {
            item.encode(e)?;
        }
        Ok(())
    }
}

#[repr(C)]
pub struct Batch<'a, H> {
    pub header: H,
    pub items: Items<'a>,
}

#[no_mangle]
#[inline(never)]
pub fn batch(x: &&Batch<Header>, e: &mut RefSizer<'_>) -> Res {
    x.header.encode(e)?;
    x.items.encode(e)?;
    Ok(())
}

#[inline(never)]
#[no_mangle]
pub fn cost(value: &Batch<Header>) -> usize {
    let mut writer = SizeWriter { bytes_written: 0 };
    let borrowed = &{ value };
    let mut encoder = RefSizer {
        writer: &mut writer,
        config: None,
    };
    #[cfg(implicit)]
    let _ = batch(borrowed, &mut encoder);
    #[cfg(not(implicit))]
    {
        let result = batch(borrowed, &mut encoder);
        if let Err(err) = result {
            match err {
                EncodeError::OtherString(s) => drop(s),
                EncodeError::Io { inner, .. } => io::release_io(inner),
                EncodeError::InvalidSystemTime { time, .. } => drop(time),
                EncodeError::UnexpectedEnd
                | EncodeError::RefCellAlreadyBorrowed { .. }
                | EncodeError::Other(_)
                | EncodeError::InvalidPathCharacters
                | EncodeError::LockFailed { .. } => (),
            }
        }
    }
    writer.bytes_written
}
mod io {
    #[inline(never)]
    pub fn release_io(inner: std::io::Error) {
        drop(inner)
    }
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(batch as *const ());
    black_box(cost as *const ());
}
