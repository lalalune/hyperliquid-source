#![forbid(unsafe_code)]
//! RE-005 Wave-20 serde_json-b harness driver (MIT, independently authored).
use tikv_jemallocator::Jemalloc;

mod gen;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;



/// Grow vectors of several element layouts so that the shared
/// `RawVecInner::reserve` / `grow_one` slow paths keep their element-layout
/// arguments (a whole program that only grows `Vec<u8>` lets IPSCCP fold them).
#[inline(never)]
fn diversify_growth(n: usize) -> usize {
    let mut a: Vec<u64> = Vec::new();
    let mut b: Vec<u32> = Vec::new();
    let mut c: Vec<[u8; 3]> = Vec::new();
    let mut d: Vec<(u64, u64, u64)> = Vec::new();
    let mut e: Vec<u16> = Vec::new();
    for i in 0..n {
        a.push(i as u64);
        b.push(i as u32);
        c.push([i as u8; 3]);
        d.push((i as u64, 1, 2));
        e.push(i as u16);
    }
    a.reserve(n);
    b.reserve(n);
    c.reserve(n);
    d.reserve(n);
    e.reserve(n);
    core::hint::black_box((&a, &b, &c, &d, &e));
    a.len() + b.len() + c.len() + d.len() + e.len()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return;
    }
    let n = diversify_growth(args.len());
    core::hint::black_box(n);
    gen::exercise_all(args[1].as_bytes());
}
