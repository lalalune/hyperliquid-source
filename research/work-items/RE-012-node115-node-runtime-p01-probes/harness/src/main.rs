#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(probes::g94::clone_s as fn(&probes::g94::S) -> probes::g94::S);
    std::hint::black_box(probes::a280::keep as fn() -> usize);
    std::hint::black_box(probes::b280::keep as fn() -> usize);
    std::hint::black_box(probes::c297::keep as fn() -> usize);
    std::hint::black_box(probes::d113::keep as fn() -> usize);
    std::hint::black_box(probes::e338::keep as fn() -> usize);
    std::hint::black_box(probes::g438::keep as fn() -> usize);
    std::hint::black_box(probes::i419::keep as fn() -> usize);
    std::hint::black_box(probes::m788::keep as fn() -> usize);
    std::hint::black_box(probes::k1058::keep as fn() -> usize);
    std::hint::black_box(probes::y913::keep as fn() -> usize);
    std::hint::black_box(dep::exercise as fn(bool));
}
