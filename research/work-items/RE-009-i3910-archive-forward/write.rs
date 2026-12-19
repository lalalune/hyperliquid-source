#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn keep() -> fn(&rocksdb::DB, rocksdb::WriteBatch) -> Result<(), rocksdb::Error> {
    rocksdb::DB::write
}
