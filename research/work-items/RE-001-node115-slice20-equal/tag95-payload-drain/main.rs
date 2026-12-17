#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(cleanup95::tag95_payload::Payload::retain_match as fn(&_, _) -> _);
    std::hint::black_box(cleanup95::dispose());
    std::hint::black_box(cleanup95::drain as fn(_));
    std::hint::black_box(cleanup95::advance as fn(&mut _) -> _);
}
