//! RE-008 node 115: std call targets (two VecDeque::remove monomorphs and two drop glues) called from c_staking_validator_lifecycle.
//! Independently authored, MIT. The element types are layout-equivalent stand-ins (size, alignment
//! and Option niche offset/value), not the original node types, which remain unknown.
use std::collections::{BTreeSet, VecDeque};

/// 48-byte, 8-aligned row; Option niche is the bool at +0x2c (None = 2).
pub struct Row48 {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub key: [u8; 20],
    pub flag: bool,
}

/// 112-byte, 8-aligned row; Option niche is a String capacity at +0x18 (None = 0x8000000000000000).
pub struct Row112 {
    pub f0: bool,
    pub f1: u16,
    pub f2: [u8; 4],
    pub f3: ([u8; 20], String),
    pub f4: [u64; 4],
    pub f5: Option<String>,
}

/// Target 0x4562190..0x456226a.
#[inline(never)]
pub fn remove_row48(d: &mut VecDeque<Row48>, i: usize) -> Option<Row48> {
    d.remove(i)
}

/// Target 0x4562050..0x4562184.
#[inline(never)]
pub fn remove_row112(d: &mut VecDeque<Row112>, i: usize) -> Option<Row112> {
    d.remove(i)
}

/// Comparison ABI only: a global allocator with the tikv-jemallocator call shape, so that drop glue
/// calls _rjem_sdallocx through the GOT as in node 115. The object is never linked or executed.
mod jemalloc_abi {
    use std::alloc::{GlobalAlloc, Layout};
    pub struct Jemalloc;
    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
    unsafe extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 8 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { _rjem_mallocx(l.size(), flags(l)) } }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(p, l.size(), flags(l)) } }
    }
}

/// Two owned byte buffers at +0x00 and +0x18 (layout-equivalent stand-in).
pub struct BufferPair {
    pub a: String,
    pub b: String,
}

/// Target 0x3d11330..0x3d11360: drop glue of BufferPair, emitted out of line through this pointer.
pub static DROP_BUFFER_PAIR: unsafe fn(*mut BufferPair) = core::ptr::drop_in_place::<BufferPair>;

/// 88-byte set element owning two byte buffers at +0x00 and +0x18 (layout-equivalent stand-in).
pub struct SetKey88 {
    pub a: String,
    pub b: String,
    pub rest: [u64; 5],
}

/// Target 0x3934a00..0x3934ae9: drop glue of BTreeSet<SetKey88> (IntoIter::dying_next loop).
pub static DROP_KEY88_SET: unsafe fn(*mut BTreeSet<SetKey88>) = core::ptr::drop_in_place::<BTreeSet<SetKey88>>;
