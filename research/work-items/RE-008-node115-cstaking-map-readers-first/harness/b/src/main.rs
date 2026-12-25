//! Links the readers of the library crate. Only the machine code is compared; the program is never run.
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { let a: Vec<String> = std::env::args().collect(); cstaking_decode::readers(a[0].as_bytes()); }
