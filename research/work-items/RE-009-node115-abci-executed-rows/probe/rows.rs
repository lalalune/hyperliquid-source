//! Drop glue of executed rows and L1Map helpers called by the owned abci bodies.
include!("types.rs");
#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Iter, L1Map};
use std::ptr::drop_in_place as glue;

#[repr(C)]
pub struct Batch {
    head: u64,
    slots: Vec<Slot>,
}

impl<'a, K, V> DoubleEndedIterator for Iter<'a, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next_back().map(|(k, v)| (k, v)),
            Self::Large(rows) => rows.next_back(),
        }
    }
}

/// Opaque 0x27a8-byte value.
pub struct Wide([u64; 0x27a8 / 8]);
impl Drop for Wide {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { opaque(self as *mut Self as *mut Error) }
    }
}
#[inline(never)]
pub fn discard(b: Box<Wide>) {
    drop(b)
}

fn main() {
    use std::hint::black_box as b;
    b(glue::<Batch> as unsafe fn(_));
    b(glue::<std::vec::Drain<'static, Slot>> as unsafe fn(_));
    b(glue::<Executed> as unsafe fn(_));
    b(glue::<Result<Executed, Error>> as unsafe fn(_));
    b(glue::<L1Map<[u8; 20], [u64; 2]>> as unsafe fn(_));
    b(discard as fn(_));
    b(<Iter<'static, u64, [u8; 32]> as DoubleEndedIterator>::next_back as fn(_) -> _);
}
