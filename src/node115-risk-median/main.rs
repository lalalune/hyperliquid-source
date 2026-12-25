//! Independently authored (MIT) host binary for the node #115 median rebuild; it exists to be
//! linked and compared by research/work-items/RE-007-i3916-risk-median-rebuild/verify.py.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let v: Vec<u64> = std::env::args().map(|a| a.len() as u64).collect();
    println!("{}", median::median(&v));
    println!("{}", median::median(std::hint::black_box(&v[1..])));
    println!("{}", median::median(std::hint::black_box(&v[..1])));
}
