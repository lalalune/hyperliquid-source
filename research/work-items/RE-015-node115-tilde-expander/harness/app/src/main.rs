#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let _ = std::hint::black_box(awsb::expand_tilde(std::hint::black_box("~/x")));
    let b = base::BuildType::Debug(base::Profile::Live);
    let _ = std::hint::black_box(base::binary_path(std::hint::black_box("x"), std::hint::black_box(b)));
}
