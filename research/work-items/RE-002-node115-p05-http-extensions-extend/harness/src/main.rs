#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
#[inline(never)]
pub fn merge(a: &mut http::Extensions, b: http::Extensions) { a.extend(b) }
fn main() {
    let mut a = http::Extensions::new(); a.insert(bb(1u32));
    let mut b = http::Extensions::new(); b.insert(bb(2u64));
    merge(&mut a, bb(b));
    println!("{}", a.get::<u32>().is_some());
}
