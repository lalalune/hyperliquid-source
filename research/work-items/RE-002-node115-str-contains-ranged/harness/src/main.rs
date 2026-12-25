//! Callers that give core::str::pattern <&str as Pattern>::is_contained_in the shape of node 115 0x1531e30.
//! Both needles are literals (26 and 4 bytes, as at the node call sites 0x153501e and 0x15360e5), so
//! interprocedural constant propagation narrows the needle length and drops the empty and one-byte arms.
//! The split collector keeps StrSearcher::next_match out of line in the same unit (node 0x15322e0).
use std::hint::black_box as bb;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod m {
    #[inline(never)]
    pub fn restart_style(s: &str) -> bool {
        s.contains("--restart-style LoopParent")
    }
    #[inline(never)]
    pub fn redirected(s: &str) -> bool {
        s.contains("2>&1")
    }
    #[inline(never)]
    pub fn split<'a>(s: &'a str, p: &str) -> Vec<&'a str> {
        s.split(p).collect()
    }
}

fn main() {
    let n = std::env::args().count();
    let s = bb("a b c 2>&1");
    let mut r = 0;
    if n > 1 { r += m::restart_style(s) as usize; }
    if n > 2 { r += m::redirected(s) as usize; }
    if n > 3 { r += m::split(s, bb(" ")).len(); }
    std::process::exit(r as i32);
}
