#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(feature_keep_db_drop)]
#[inline(never)]
fn keep_db_drop(db: rocksdb::DB) {
    let b: Box<dyn std::any::Any> = Box::new(db);
    std::hint::black_box(b);
}

fn main() {
    std::hint::black_box(route_tree::keep as *const ());
    #[cfg(feature_keep_db_drop)]
    std::hint::black_box(keep_db_drop as *const ());
}
