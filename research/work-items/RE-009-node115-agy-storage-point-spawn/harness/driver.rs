#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    blocking::retain();
}
