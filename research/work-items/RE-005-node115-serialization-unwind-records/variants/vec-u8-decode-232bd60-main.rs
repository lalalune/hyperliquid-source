#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;
use std::hint::black_box;

type Dec = DecoderImpl<SliceReader<'static>, Configuration>;

fn main() {
    black_box(decode_vec_with::<u16, Dec> as fn(&mut Dec, fn(&mut Dec) -> Result<u16, DecodeError>) -> Result<Vec<u16>, DecodeError>);
    black_box(decode_vec_with::<u8, Dec> as fn(&mut Dec, fn(&mut Dec) -> Result<u8, DecodeError>) -> Result<Vec<u8>, DecodeError>);
}
