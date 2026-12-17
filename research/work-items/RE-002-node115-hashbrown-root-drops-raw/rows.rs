//! Compile-only projections for two related 88-byte root dispatch receivers.
#![forbid(unsafe_code)]
use bytes::Bytes;
use std::hint::black_box;
use std::mem::{align_of, offset_of, size_of};

#[repr(C)]
struct Record {
    first: Bytes,
    tag: [u8; 32],
    left: u64,
    right: u64,
    last: u32,
}

const _: () = {
    assert!(size_of::<Record>() == 88);
    assert!(size_of::<Option<Record>>() == 88);
    assert!(align_of::<Record>() == 8);
    assert!(offset_of!(Record, first) == 0);
    assert!(offset_of!(Record, tag) == 32);
    assert!(offset_of!(Record, left) == 64);
    assert!(offset_of!(Record, right) == 72);
    assert!(offset_of!(Record, last) == 80);
};

trait Layout {
    fn active(&self) -> bool;
    fn size(&self) -> usize;
}

impl Layout for Record {
    fn active(&self) -> bool {
        true
    }
    fn size(&self) -> usize {
        size_of::<Self>()
    }
}

impl Layout for Option<Record> {
    fn active(&self) -> bool {
        self.is_some()
    }
    fn size(&self) -> usize {
        size_of::<Self>()
    }
}

fn keep<T: Layout + 'static>(value: T) {
    let obj: Box<dyn Layout> = Box::new(value);
    black_box((obj.active(), obj.size(), obj));
}

fn main() {
    black_box(keep::<Record> as *const ());
    black_box(keep::<Option<Record>> as *const ());
}
