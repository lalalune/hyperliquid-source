//! One use of the compressor of lz4_flex 0.11.6, so that rustc emits the panic locations of its size arithmetic.
use std::hint::black_box;

fn main() {
    black_box(lz4_flex::block::compress_prepend_size as fn(&[u8]) -> Vec<u8>);
}
