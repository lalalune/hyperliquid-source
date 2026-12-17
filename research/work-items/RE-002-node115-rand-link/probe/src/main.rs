use rand::{rngs::ThreadRng, Rng, RngCore};
use std::error::Error;
use std::fmt::{Debug, Display, Formatter, Result};
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn formats<T: Error>() {
    black_box(<T as Debug>::fmt as fn(&T, &mut Formatter) -> Result);
    black_box(<T as Display>::fmt as fn(&T, &mut Formatter) -> Result);
}

fn main() {
    formats::<getrandom::Error>();
    formats::<rand_core::Error>();
    let mut rng = black_box(rand::thread_rng());
    black_box(rand::thread_rng as fn() -> ThreadRng);
    black_box(rng.gen_range(0_u64..black_box(25)));
    black_box(rng.next_u64());
    black_box(<ThreadRng as RngCore>::fill_bytes as fn(&mut ThreadRng, &mut [u8]));
    black_box(<rand_core::OsRng as RngCore>::fill_bytes as fn(&mut rand_core::OsRng, &mut [u8]));
}
