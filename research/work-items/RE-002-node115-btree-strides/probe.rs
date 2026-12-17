#![forbid(unsafe_code)]
use std::{collections::{BTreeMap, VecDeque}, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Heap<const N: usize>(Vec<u8>, [u64; N]);
#[repr(C)]
struct Pair<const N: usize>(Vec<u8>, Vec<u8>, [u64; N]);

// Instantiate plain and owning values separately. The zero-length padding
// in Pair<0> still permits both Vec fields to be released.
macro_rules! values {
    ($key:ty => $($value:ty),+) => {
        $(black_box(BTreeMap::<$key, $value>::remove_entry::<$key> as *const ());)+
    };
}

fn main() {
    values!([u8; 4] => (), u32, [u32; 3], [u64; 2]);
    values!(u32 => (), u32, [u32; 3], [u64; 2]);
    values!([u8; 8] => (), u64, [u32; 3], [u64; 2], [u64; 3], Heap<0>, Vec<u8>, [u64; 4], Heap<1>,
        VecDeque<u8>, [u64; 5], Heap<2>, [u64; 6], Heap<3>, Pair<0>, [u64; 7], Heap<4>, Pair<1>,
        [u64; 8], Heap<5>, Pair<2>, [u64; 9], Heap<6>, Pair<3>, [u64; 11], Heap<8>, Pair<5>, [u64;
        13], Heap<10>, Pair<7>, [u64; 16], Heap<13>, Pair<10>, [u64; 19], Heap<16>, Pair<13>,
        [u64; 21], Heap<18>, Pair<15>, [u64; 27], Heap<24>, Pair<21>, [u64; 37], Heap<34>,
        Pair<31>);
    values!([u32; 2] => (), u64, [u32; 3], [u64; 2], [u64; 3], Heap<0>, Vec<u8>, [u64; 4],
        Heap<1>, VecDeque<u8>, [u64; 5], Heap<2>, [u64; 6], Heap<3>, Pair<0>, [u64; 7], Heap<4>,
        Pair<1>, [u64; 8], Heap<5>, Pair<2>, [u64; 9], Heap<6>, Pair<3>, [u64; 11], Heap<8>,
        Pair<5>, [u64; 13], Heap<10>, Pair<7>, [u64; 16], Heap<13>, Pair<10>, [u64; 19], Heap<16>,
        Pair<13>, [u64; 21], Heap<18>, Pair<15>, [u64; 27], Heap<24>, Pair<21>, [u64; 37],
        Heap<34>, Pair<31>);
    values!(u64 => (), u64, [u32; 3], [u64; 2], [u64; 3], Heap<0>, Vec<u8>, [u64; 4], Heap<1>,
        VecDeque<u8>, [u64; 5], Heap<2>, [u64; 6], Heap<3>, Pair<0>, [u64; 7], Heap<4>, Pair<1>,
        [u64; 8], Heap<5>, Pair<2>, [u64; 9], Heap<6>, Pair<3>, [u64; 11], Heap<8>, Pair<5>, [u64;
        13], Heap<10>, Pair<7>, [u64; 16], Heap<13>, Pair<10>, [u64; 19], Heap<16>, Pair<13>,
        [u64; 21], Heap<18>, Pair<15>, [u64; 27], Heap<24>, Pair<21>, [u64; 37], Heap<34>,
        Pair<31>);
    values!([u8; 16] => (), u64, [u64; 2], [u64; 3], Heap<0>, Vec<u8>, [u64; 4], Heap<1>,
        VecDeque<u8>, [u64; 5], Heap<2>);
    values!([u32; 4] => (), u64, [u64; 2], [u64; 3], Heap<0>, Vec<u8>, [u64; 4], Heap<1>,
        VecDeque<u8>, [u64; 5], Heap<2>);
    values!([u64; 2] => (), u64, [u64; 2], [u64; 3], Heap<0>, Vec<u8>, [u64; 4], Heap<1>,
        VecDeque<u8>, [u64; 5], Heap<2>);
    values!([u8; 20] => (), u32, [u32; 3], [u64; 2], [u64; 3], Heap<0>, Vec<u8>, [u64; 4],
        Heap<1>, VecDeque<u8>, [u64; 5], Heap<2>, [u64; 11], Heap<8>, Pair<5>);
    values!([u32; 5] => (), u32, [u32; 3], [u64; 2], [u64; 3], Heap<0>, Vec<u8>, [u64; 4],
        Heap<1>, VecDeque<u8>, [u64; 5], Heap<2>, [u64; 11], Heap<8>, Pair<5>);
    values!([u8; 24] => (), [u32; 5], [u64; 3], Heap<0>, Vec<u8>, [u64; 31], Heap<28>, Pair<25>);
    values!([u32; 6] => (), [u32; 5], [u64; 3], Heap<0>, Vec<u8>, [u64; 31], Heap<28>, Pair<25>);
    values!([u64; 3] => (), [u32; 5], [u64; 3], Heap<0>, Vec<u8>, [u64; 31], Heap<28>, Pair<25>);
    values!([u8; 32] => (), [u32; 3], [u64; 2], [u64; 8], Heap<5>, Pair<2>, [u64; 9], Heap<6>,
        Pair<3>, [u64; 11], Heap<8>, Pair<5>, [u64; 16], Heap<13>, Pair<10>, [u64; 34], Heap<31>,
        Pair<28>, [u64; 47], Heap<44>, Pair<41>);
    values!([u32; 8] => (), [u32; 3], [u64; 2], [u64; 8], Heap<5>, Pair<2>, [u64; 9], Heap<6>,
        Pair<3>, [u64; 11], Heap<8>, Pair<5>, [u64; 16], Heap<13>, Pair<10>, [u64; 34], Heap<31>,
        Pair<28>, [u64; 47], Heap<44>, Pair<41>);
    values!([u64; 4] => (), [u32; 3], [u64; 2], [u64; 8], Heap<5>, Pair<2>, [u64; 9], Heap<6>,
        Pair<3>, [u64; 11], Heap<8>, Pair<5>, [u64; 16], Heap<13>, Pair<10>, [u64; 34], Heap<31>,
        Pair<28>, [u64; 47], Heap<44>, Pair<41>);
    values!([u8; 12] => [u64; 3], Heap<0>, Vec<u8>);
    values!([u32; 3] => [u64; 3], Heap<0>, Vec<u8>);
    values!([u8; 64] => (), [u64; 5], Heap<2>, [u64; 9], Heap<6>, Pair<3>);
    values!([u32; 16] => (), [u64; 5], Heap<2>, [u64; 9], Heap<6>, Pair<3>);
    values!([u64; 8] => (), [u64; 5], Heap<2>, [u64; 9], Heap<6>, Pair<3>);
    values!([u8; 408] => ());
    values!([u32; 102] => ());
    values!([u64; 51] => ());
}
