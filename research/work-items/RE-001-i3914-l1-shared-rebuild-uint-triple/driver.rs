#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
extern crate candidate;
fn main(){std::hint::black_box(candidate::uint_triple(std::hint::black_box(&[1,2,3])));}
