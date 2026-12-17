#[allow(dead_code)]
#[path = "../../../../../src/node115-digest-vote-admission/history.rs"]
mod history;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(history::collect_keys::<history::HeightWords> as fn(_) -> _);
}
