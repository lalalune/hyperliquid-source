// MIT. Only native vendored buffer code runs. The callback records slice lengths.
use block_buffer::{
    EagerBuffer, LazyBuffer,
    array::{Array, typenum::U128},
};
use std::mem::size_of;

fn main() {
    assert_eq!(size_of::<Array<u8, U128>>(), 128);
    assert_eq!(size_of::<EagerBuffer<U128>>(), 128);
    assert_eq!(size_of::<LazyBuffer<U128>>(), 129);
    for n in 0..=320 {
        let mut buf = EagerBuffer::<U128>::default();
        let mut calls = Vec::new();
        let mut lazy = LazyBuffer::<U128>::default();
        let mut deferred = Vec::new();
        for bytes in [&[1u8; 32][..], &[2; 32], &[3; 320][..n]] {
            buf.digest_blocks(bytes, |blocks| calls.push(blocks.len()));
            lazy.digest_blocks(bytes, |b| deferred.push(b.len()));
        }
        println!(
            "{n} {} {calls:?} {} {deferred:?}",
            buf.get_pos(),
            lazy.get_pos()
        );
    }
}
