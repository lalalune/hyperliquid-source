pub fn listing(e: std::io::Error) -> anyhow::Error {
    e.into()
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    retain(std::io::Error::last_os_error());
    std::hint::black_box(listing(std::io::Error::last_os_error()));
}
#[inline(never)]
fn retain(e: std::io::Error) {
    std::hint::black_box(&e as &dyn std::error::Error);
}
