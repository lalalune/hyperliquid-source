// Build device only (not a claim about node #115): users of alloc collection generics, so that the
// codegen unit holding alloc instances stays apart from the reader when units are merged.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

macro_rules! fill {
    ($(($name:ident, $t:ty)),*) => {$(
        #[inline(never)]
        pub fn $name(n: u64) -> usize {
            let mut m: BTreeMap<$t, $t> = BTreeMap::new();
            let mut d: VecDeque<$t> = VecDeque::new();
            for i in 0..n { m.insert(black_box(i as $t), i as $t); d.push_back(i as $t); }
            m.retain(|k, _| *k > 1);
            let v: Vec<$t> = m.values().copied().chain(d.drain(..)).collect();
            m.len() + v.len()
        }
    )*};
}
fill!((f8, u8), (f16, u16), (f32, u32), (f64, u64), (fi8, i8), (fi16, i16), (fi32, i32), (fi64, i64), (f128, u128), (fi128, i128), (fus, usize), (fis, isize));

pub fn all(n: u64) -> usize {
    f8(n) + f16(n) + f32(n) + f64(n) + fi8(n) + fi16(n) + fi32(n) + fi64(n) + f128(n) + fi128(n) + fus(n) + fis(n)
}
