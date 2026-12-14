//! Reviewer probe (btdrops): out-of-line std `BTreeMap<u64, V>::remove` for 16-byte, align-4, niche-free values,
//! taken through a function pointer so the std instance itself is emitted (residual node #115 0x51d5a40, 0x51d8900).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use core::hint::black_box;
use std::collections::BTreeMap;

macro_rules! rmp {
    ($($v:ty),* $(,)?) => { $(
        black_box(BTreeMap::<u64, $v>::remove::<u64> as fn(&mut BTreeMap<u64, $v>, &u64) -> Option<$v>);
    )* };
}

#[inline(never)]
pub fn ptrs() {
    rmp!([u32; 4], (u32, u32, u32, u32), (u32, [u32; 3]), ([u32; 2], [u32; 2]), [i32; 4], [f32; 4]);
}

pub fn run_all(n: usize) -> usize {
    ptrs();
    let f = black_box(BTreeMap::<u64, [u32; 4]>::remove::<u64> as fn(&mut BTreeMap<u64, [u32; 4]>, &u64) -> Option<[u32; 4]>);
    let mut m: BTreeMap<u64, [u32; 4]> = BTreeMap::new();
    m.insert(n as u64, [n as u32; 4]);
    f(&mut m, &(n as u64)).is_some() as usize
}
