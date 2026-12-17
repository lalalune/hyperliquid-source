use bincode_fork::{decode_vec_with, Configuration, DecodeError, DecoderImpl, SliceReader};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use types96::{grow_host, T96};

fn main() {
    type Dec = DecoderImpl<SliceReader<'static>, Configuration>;
    black_box(grow_host as *const ());
    black_box(
        decode_vec_with::<T96, Dec>
            as fn(&mut Dec, fn(&mut Dec) -> Result<T96, DecodeError>) -> Result<Vec<T96>, DecodeError>,
    );
}
