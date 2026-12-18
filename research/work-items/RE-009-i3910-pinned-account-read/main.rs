#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use rocksdb::DB;
use std::hint::black_box;
fn contains(db: &DB, key: Vec<u8>) -> bool {
    db.get_pinned(key).unwrap().is_some()
}
fn read(db: &DB, key: Vec<u8>) -> Result<Option<rocksdb::DBPinnableSlice<'_>>, rocksdb::Error> {
    db.get_pinned(key)
}
fn main() {
    black_box(
        read as fn(&DB, Vec<u8>) -> Result<Option<rocksdb::DBPinnableSlice<'_>>, rocksdb::Error>,
    );
    black_box(contains as fn(&DB, Vec<u8>) -> bool);
}
