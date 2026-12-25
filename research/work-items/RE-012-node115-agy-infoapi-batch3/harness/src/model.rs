//! Protected chain state and reply layouts for node #115 info-api Batch 3.
pub use sampler::{ActionError, Address, PerpDex, Reply38};
use std::{hint::black_box, ops::Range, sync::LazyLock};

pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}

#[repr(C)]
pub struct Chain {
    pub pad0: [u8; 0x90],
    pub f90: [u64; 4],
    pub pad1: [u8; 0x5c0],
    pub f670: [u64; 4],
    pub pad2: [u8; 0xca0],
    pub dexs: [u64; 8],
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<State>() == 0x470);
    assert!(offset_of!(State, chain) == 0x450);
    assert!(offset_of!(Chain, f90) == 0x90);
    assert!(offset_of!(Chain, f670) == 0x670);
    assert!(offset_of!(Chain, dexs) == 0x1330);
    assert!(size_of::<Reply38>() == 0x38);
};

pub type Reply<T> = Result<T, ActionError>;

pub struct PerpRow {
    pub name: String,
    pub rest: [u64; 8],
}

#[repr(C)]
pub struct PerpIter<'a> {
    pub d0: &'a PerpDex,
    pub r: Range<usize>,
    pub d1: &'a PerpDex,
    pub d2: &'a PerpDex,
}

#[inline(never)]
pub fn collect_2eed380(it: PerpIter<'_>) -> Vec<PerpRow> {
    black_box(it);
    assert!(black_box(true));
    black_box(None).unwrap()
}
