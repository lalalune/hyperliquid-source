//! Keeps the function under comparison referenced. Never run.
use base::{dispatch, prepare, ApiUrl};
use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Node #115 0x155f8d0: the client thread body. Runs the run-client binary against the API route of the chain tag.
#[inline(never)]
pub fn run_client(mode: u8) -> ! {
    let arg = format!("--api-url {}", ApiUrl::from_chain_tag(mode));
    let entry = prepare("run-client", arg, 2, 1, None);
    dispatch(vec![entry])
}

/// Other owners of an entry in the same crate (the target keeps the entry drop out of line).
#[inline(never)]
pub fn keep(e: base::Entry) -> usize {
    black_box(&e).args.len()
}

#[inline(never)]
pub fn keep2(e: base::Entry) -> usize {
    black_box(&e).name.len()
}

fn main() {
    let n = std::env::args().count() as u8;
    if black_box(n) > 5 {
        let f: fn(u8) -> ! = black_box(run_client);
        f(n)
    }
    if black_box(n) > 7 {
        black_box(keep(prepare("a", String::new(), 0, 0, None)) + keep2(prepare("b", String::new(), 0, 0, None)));
    }
}
