#![forbid(unsafe_code)]

use bincode_fork::{decode_vec_with, Configuration, DecodeError, DecoderImpl, SliceReader};
use std::hint::black_box;
use types_cgu2::{grow_host_struct, T32BoxPair};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    type Dec = DecoderImpl<SliceReader<'static>, Configuration>;
    black_box(grow_host_struct as *const ());
    black_box(
        decode_vec_with::<T32BoxPair, Dec>
            as fn(
                &mut Dec,
                fn(&mut Dec) -> Result<T32BoxPair, DecodeError>,
            ) -> Result<Vec<T32BoxPair>, DecodeError>,
    );
}
