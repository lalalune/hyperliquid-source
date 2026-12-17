#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let r: Option<String> = std::hint::black_box(None);
    let h = hub::new_hub(hub::DbHubConfig { root: r });
    std::hint::black_box(&h);
}
