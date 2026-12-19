//! Vec<&K>::extend from the keys of a node115-base L1Map (one function per row layout).
//! The program is compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::hint::black_box as b;
type A20 = [u8; 20];
macro_rules! keys {
    ($name:ident, $k:ty, $v:ty) => {
        #[inline(never)]
        pub fn $name<'a>(m: &'a L1Map<$k, $v>, v: &mut Vec<&'a $k>) {
            v.extend(m.iter().map(|(k, _)| k))
        }
    };
}
keys!(e1, u64, [u64; 5]);
keys!(e2, [u64; 2], [u64; 4]);
keys!(e3, A20, (u64, [u32; 5]));
keys!(e4, u64, String);
keys!(e5, (u64, u64), [u64; 4]);
keys!(e6, [u64; 4], [u64; 2]);
keys!(e7, A20, [u64; 3]);
fn main() {
    b(e1 as fn(_, _));
    b(e2 as fn(_, _));
    b(e3 as fn(_, _));
    b(e4 as fn(_, _));
    b(e5 as fn(_, _));
    b(e6 as fn(_, _));
    b(e7 as fn(_, _));
}
