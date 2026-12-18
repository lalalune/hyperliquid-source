#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(revm_precompile::crypto());
    std::hint::black_box(revm_precompile::Precompiles::osaka());
}
