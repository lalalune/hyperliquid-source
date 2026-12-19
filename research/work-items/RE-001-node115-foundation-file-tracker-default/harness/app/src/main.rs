#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let spec = base::default::FileSpec { path: std::hint::black_box(String::from("override.json")), create: std::hint::black_box(false) };
    let chain = std::hint::black_box(1u8);
    let _ = std::hint::black_box(base::default::load_or_default(spec, &chain));
}
