#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let a = std::hint::black_box(3u64);
    if a.checked_add(7).is_some() {
        node115_overflow_event::overflow_event::overflow_event(std::hint::black_box(node115_overflow_event::overflow_event::Kind::K0));
    }
    if a > 1 {
        node115_overflow_event::overflow_event::reset();
    }
}
