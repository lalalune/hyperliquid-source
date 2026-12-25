// MIT. Link-only root. The probe is never executed.
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    std::hint::black_box(chrono::Local::now());
}
