#![forbid(unsafe_code)]

use bincode_fork::{decode_vec_with, Configuration, DecodeError, DecoderImpl, SliceReader};
use std::hint::black_box;
use types_crate::grow_host_pair;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    type Dec = DecoderImpl<SliceReader<'static>, Configuration>;
    black_box(grow_host_pair as *const ());
    black_box(
        decode_vec_with::<(Box<[u8]>, Box<[u8]>), Dec>
            as fn(
                &mut Dec,
                fn(&mut Dec) -> Result<(Box<[u8]>, Box<[u8]>), DecodeError>,
            ) -> Result<Vec<(Box<[u8]>, Box<[u8]>)>, DecodeError>,
    );
    let d1: Box<dyn std::any::Any> = Box::new(Option::<Vec<(Box<[u8]>, Box<[u8]>)>>::None);
    black_box(d1);
}
