//! MIT. Read closures of the info server under the profiled lock. #115 closures at
//! 0x2a46780, 0x2a5b250, 0x2a3f080, 0x2a38440, 0x2a59830 and 0x2a36bc0.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod lock;
pub mod model;
pub mod reads;
#[cfg(test)]
mod tests;
fn main() {
    reads::keep();
}
