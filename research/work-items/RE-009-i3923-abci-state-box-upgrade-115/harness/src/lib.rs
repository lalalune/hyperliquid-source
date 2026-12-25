//! RE-009 #3923 (MIT). Vehicle for node #115 0x3c13610: Box<A> -> Box<B> through an out-of-line conversion
//! (l2::upgrade, a GOT call in #115 to 0x3c2e860). A, B, X, Y are layout stand-ins (sizes 0x27a8, 0x42c8, 32, 48).
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use l2::{A, B, X, Y};
#[inline(never)]
pub fn up(a: Box<A>, x: X, y: Y) -> Box<B> {
    Box::new(l2::upgrade(&a, x, y))
}
#[unsafe(no_mangle)]
pub fn keep(a: Box<A>, x: X, y: Y) -> usize {
    let b = up(a, x, y);
    b.s.len()
}
#[unsafe(no_mangle)]
pub fn keep2(a: Box<A>, x: X, y: Y) -> Box<B> { up(a, x, y) }
