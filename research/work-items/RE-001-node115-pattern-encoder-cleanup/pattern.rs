use log4rs::encode::{pattern::PatternEncoder, Encode};
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn erase(p: &PatternEncoder) -> &dyn Encode {
    p
}
fn main() { std::hint::black_box(erase as *const ()); }
