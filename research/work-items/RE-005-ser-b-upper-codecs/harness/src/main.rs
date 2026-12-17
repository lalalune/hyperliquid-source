use probe::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn reserve(v: &mut Vec<u64>, n: usize) {
    v.reserve(n);
}
fn reserve_bytes(v: &mut Vec<u8>, n: usize) {
    v.reserve(n);
}
fn main() {
    black_box(
        encode_to_vec_ref::<selector::SelectorFrame>
            as fn(&selector::SelectorFrame, Configuration) -> _,
    );
    black_box(<u32 as Encode>::encode::<VecWriter> as fn(&u32, &mut EncoderImpl<VecWriter>) -> _);
    black_box(reserve as fn(&mut Vec<u64>, usize));
    black_box(reserve_bytes as fn(&mut Vec<u8>, usize));
}
