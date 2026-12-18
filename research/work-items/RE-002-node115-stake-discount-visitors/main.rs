#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let input = std::hint::black_box("[]");
    typed_first::exercise(input);
    typed_second::exercise(input);
    typed_third::exercise(input);
}
