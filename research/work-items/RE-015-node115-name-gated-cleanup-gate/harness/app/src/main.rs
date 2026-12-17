#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let s = std::hint::black_box(String::from("y"));
    let _ = std::hint::black_box(store::remove_other(&s, std::hint::black_box(3)));
    store::cleanup(std::hint::black_box(2u8).into(), std::hint::black_box(String::from("x")));
}
