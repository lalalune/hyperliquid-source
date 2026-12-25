// MIT. Keep the vendored split, quote and encode paths in an ordinary Rust link.
#![forbid(unsafe_code)]
use rayon::iter::{plumbing::{Producer, ProducerCallback}, IndexedParallelIterator};
use rayon::prelude::*;
use std::hint::black_box;

struct Split(usize);

impl<T: Send> ProducerCallback<T> for Split {
    type Output = usize;

    #[inline(never)]
    fn callback<P: Producer<Item = T>>(self, producer: P) -> usize {
        let (left, _) = producer.split_at(self.0);
        left.into_iter().len()
    }
}

#[inline(never)]
fn split(slice: &[u8], index: usize) -> usize {
    slice.par_iter().with_producer(Split(index))
}

fn main() {
    black_box(split as *const ());
    black_box(base64::encode::<&'static [u8]> as *const ());
    black_box(shlex::bytes::try_quote as *const ());
}
