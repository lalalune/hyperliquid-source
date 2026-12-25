#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn encoded_input(input: &[u8]) -> String {
    base64::encode(input)
}
#[no_mangle]
pub fn decode_fmt(e: &rmp_serde::decode::Error) -> String {
    format!("{e}")
}
#[no_mangle]
pub fn path(input: &std::path::Path) -> Result<std::ffi::CString, String> {
    std::ffi::CString::new(input.to_string_lossy().as_bytes())
        .map_err(|err| format!("Failed to convert path to CString: {err}"))
}
#[no_mangle]
pub fn discard_db(db: rocksdb::DB) {
    drop(db);
}
#[no_mangle]
pub fn keep_read(opt: rocksdb::ReadOptions) {
    drop(opt);
}
#[no_mangle]
pub fn read<'a>(
    db: &'a rocksdb::DB,
    key: &[u8],
) -> Result<Option<rocksdb::DBPinnableSlice<'a>>, rocksdb::Error> {
    db.get_pinned(key)
}
#[no_mangle]
pub fn put(db: &rocksdb::DB, batch: rocksdb::WriteBatch) -> Result<(), rocksdb::Error> {
    db.write(batch)
}

// Keep the ordinary owned-key specialization alongside the slice input.
#[no_mangle]
pub fn owned<'a>(
    db: &'a rocksdb::DB,
    key: Vec<u8>,
) -> Result<Option<rocksdb::DBPinnableSlice<'a>>, rocksdb::Error> {
    db.get_pinned(key)
}
#[no_mangle]
pub fn fresh_iterator(db: &rocksdb::DB) -> rocksdb::DBRawIterator<'_> {
    db.raw_iterator()
}
#[no_mangle]
pub fn release_iterator(it: rocksdb::DBRawIterator<'_>) {
    drop(it)
}
#[no_mangle]
pub fn hold_db() -> unsafe fn(*mut rocksdb::DB) {
    std::ptr::drop_in_place::<rocksdb::DB>
}
#[no_mangle]
pub fn hold_options() -> unsafe fn(*mut rocksdb::ReadOptions) {
    std::ptr::drop_in_place::<rocksdb::ReadOptions>
}
#[no_mangle]
pub fn hold_iterator() -> unsafe fn(*mut rocksdb::DBRawIterator<'static>) {
    std::ptr::drop_in_place::<rocksdb::DBRawIterator<'static>>
}
