//! Node #115 0x5b569b0: header, then a length-prefixed slice of `Arc<Vec<u8>>`, counted through `RefSizer`.
use size_model::*;
use std::hint::black_box;
use std::sync::Arc;

/// Stand-in for the header encoder 0x5829040; only its call interface is modelled.
pub struct HeaderFields(pub [u64; 48]);
impl Encode for HeaderFields {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        black_box(&self.0);
        black_box(e as *mut E);
        e.writer().write(black_box(&[1u8, 2][..]))
    }
}
pub struct Header(pub HeaderFields);
impl Encode for Header {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0.encode(e)?;
        Ok(())
    }
}

#[repr(C)]
pub struct Items(pub *const Arc<Vec<u8>>, pub usize);
impl Encode for Items {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        let items = unsafe { std::slice::from_raw_parts(self.0, self.1) };
        varint_u64(e.writer(), items.len() as u64)?;
        for item in items {
            item.encode(e)?;
        }
        Ok(())
    }
}

#[repr(C)]
pub struct Batch<H> {
    pub header: H,
    pub items: Items,
}

#[no_mangle]
#[inline(never)]
pub fn batch(x: &&Batch<Header>, e: &mut RefSizer<'_>) -> Res {
    x.header.encode(e)?;
    x.items.encode(e)?;
    Ok(())
}

// Negative controls: no wrapper around the header, and the slice result returned directly.
#[no_mangle]
#[inline(never)]
pub fn neg_batch_bare_header(x: &&Batch<HeaderFields>, e: &mut RefSizer<'_>) -> Res {
    x.header.encode(e)?;
    x.items.encode(e)?;
    Ok(())
}
#[no_mangle]
#[inline(never)]
pub fn neg_batch_tail(x: &&Batch<Header>, e: &mut RefSizer<'_>) -> Res {
    x.header.encode(e)?;
    x.items.encode(e)
}

fn main() {
    black_box(batch as *const ());
    black_box(neg_batch_bare_header as *const ());
    black_box(neg_batch_tail as *const ());
}
