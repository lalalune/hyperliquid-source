#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn grow(x: &mut Vec<u64>, n: usize) {
    x.reserve(n)
}
fn writer(s: &mut String) -> &mut dyn core::fmt::Write {
    s
}
fn main() {
    std::hint::black_box(writer as fn(&mut String) -> &mut dyn core::fmt::Write);
    std::hint::black_box(grow as fn(&mut Vec<u64>, usize));
}
