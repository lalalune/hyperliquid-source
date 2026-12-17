//! Copied from RE-005-i3929-serialization-vec-decode/app.rs plus export_vec_with!(u8). MIT.
#![forbid(unsafe_code)]
extern crate bincode_fork;
extern crate tikv_jemallocator;
extern crate types_crate;

use bincode_fork::{
    decode_vec_with, Configuration, Decode, DecodeError, DecoderImpl, SliceReader,
};
use std::hint::black_box;
use types_crate::{grow_host, T104A8, T24A8, T32A1, T32A8, T72A8, T72A8Dir, T96A8};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    type Dec = DecoderImpl<SliceReader<'static>, Configuration>;
    black_box(grow_host as *const ());

    macro_rules! export_vec_with {
        ($t:ty) => {
            black_box(
                decode_vec_with::<$t, Dec>
                    as fn(&mut Dec, fn(&mut Dec) -> Result<$t, DecodeError>) -> Result<Vec<$t>, DecodeError>,
            );
        };
    }

    export_vec_with!(u8);
    export_vec_with!(T24A8);
    export_vec_with!(T32A1);
    export_vec_with!(T32A8);
    export_vec_with!(T72A8);
    export_vec_with!(T96A8);
    export_vec_with!(T104A8);

    // Internalized direct `<Vec<T72A8> as Decode>::decode` call (elides `sret` return copy).
    let mut dec = DecoderImpl {
        reader: SliceReader {
            slice: black_box(&[]),
        },
        config: Configuration {
            limit: black_box(None),
        },
        bytes_read: black_box(0),
    };
    let _ = black_box(<Vec<T72A8Dir> as Decode>::decode(&mut dec));
    let _ = black_box(<Vec<T72A8Dir> as Decode>::decode(&mut dec));
    black_box(&dec);
}
