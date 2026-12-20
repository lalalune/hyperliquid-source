//! Keep the concrete vector reader and the two distinct cleanup contexts.
#![forbid(unsafe_code)]

use bincode_fork::{
    decode_slice_len, Configuration, DecodeError, Decoder, DecoderImpl, SliceReader,
    MAX_PREALLOCATION_SIZE,
};
use messages::*;
use std::hint::black_box;
use std::ptr::drop_in_place as drop_fn;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Input = DecoderImpl<SliceReader<'static>, Configuration>;

const _: () = {
    assert!(size_of::<Header>() == 0x178);
    assert!(size_of::<Loaded>() == 0x190);
    assert!(align_of::<Loaded>() == 8);
    assert!(std::mem::offset_of!(Loaded, header.parent) == 24);
    assert!(std::mem::offset_of!(Loaded, buffers) == 376);
    assert!(size_of::<Digest>() == 32);
    assert!(size_of::<Bytes>() == 8);
    assert!(MAX_PREALLOCATION_SIZE / size_of::<Loaded>() == 2621);
};

fn keep_reader() {
    black_box(
        decode_vec_with::<Loaded, Input>
            as fn(
                &mut Input,
                fn(&mut Input) -> Result<Loaded, DecodeError>,
            ) -> Result<Vec<Loaded>, DecodeError>,
    );
}

fn main() {
    black_box(drop_fn::<Loaded> as *const ());
    black_box(drop_fn::<Vec<Bytes>> as *const ());
    black_box(drop_fn::<Parent> as *const ());
    keep_reader();
    black_box(bincode_fork::slow_paths());
    black_box(drop_fn::<Vec<Tc>> as *const ());
    black_box(messages::resize_rows as *const ());
    black_box(messages::append as *const ());
    black_box(drop_fn::<Vec<Loaded>> as *const ());
    black_box(drop_fn::<Option<Vec<Loaded>>> as *const ());
    black_box(other::consume as *const ());
    black_box(
        <std::collections::btree_map::IntoIter<Address, Signature> as Iterator>::next as *const (),
    );
    black_box(drop_fn::<Tc> as *const ());
    black_box(drop_fn::<Option<Qc>> as *const ());
    black_box(drop_fn::<Qc> as *const ());
    black_box(arc::release as *const ());
}

mod other {
    use super::*;
    #[inline(never)]
    pub fn consume(mut rows: Vec<Loaded>) {
        rows.clear();
        std::hint::black_box(rows);
    }
}

include!("reader.rs");

#[cfg(test)]
mod cases;
