use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(openssl_probe::try_init_openssl_env_vars as unsafe fn() -> bool);
    black_box(openssl_probe::probe as fn() -> _);
}
