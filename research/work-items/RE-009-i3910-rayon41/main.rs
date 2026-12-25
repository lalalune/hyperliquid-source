// RE-009 #3910. Build only, no target code or data.
#![forbid(unsafe_code)]

use rayon::prelude::*;
use std::hint::black_box;

mod root;
pub mod root_dispatch;
pub mod snapshot_root;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    root::keep();
    black_box(bulk as fn(_, _) -> _);
    black_box(rayon::join(|| black_box(1u32), || black_box(2u64)));
}

// Keep an unrelated zip and join in this crate as code-generation context.
fn bulk(keys: &[usize], values: &mut [u64]) -> Result<(), u8> {
    keys.par_iter().zip(values).try_for_each(|(&k, v)| {
        if k == 0 {
            Err(0)
        } else {
            *v = k as u64;
            Ok(())
        }
    })
}
