use rand_core::{OsRng, RngCore};
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut bytes = [0; 20];
    OsRng.fill_bytes(black_box(&mut bytes));
    black_box(<OsRng as RngCore>::fill_bytes as fn(&mut OsRng, &mut [u8]));
}
