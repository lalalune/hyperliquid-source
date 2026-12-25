//! Read closures of the profiled reader-writer lock, node #115. One compared body per address.
#![deny(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Repeats a call until a stand-in is too large to inline.
macro_rules! fill { ($e:expr) => {{ seven!($e); seven!($e); seven!($e); seven!($e); seven!($e); seven!($e) }}; }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }
pub mod lock;
pub mod lookup;
pub mod model;
pub mod other;
pub mod raw;
pub mod reads;
fn main() {
    reads::keep();
    std::hint::black_box((lookup::bulk as *const (), other::others as *const (), other::find as *const ()));
    std::hint::black_box(sampler::release as *const ());
}
