#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let dir = db::OwnedDbDir::new(std::hint::black_box(String::from("fixture")));
    std::hint::black_box(dir);
}
