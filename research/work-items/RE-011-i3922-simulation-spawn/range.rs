use std::{hint::black_box, sync::Arc};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
struct Reader {
    bytes: Vec<u8>,
    db: Arc<u64>,
    flag: u8,
}
#[allow(dead_code)]
struct Row([u64; 124]);
#[inline(never)]
fn worker(reader: Reader, lo: u64, hi: u64) -> Vec<Row> {
    black_box((reader, lo, hi));
    black_box(Vec::new())
}
fn retain<F: FnOnce() -> Vec<Row> + Send + 'static>(_: F) {
    black_box(tokio::task::spawn_blocking::<F, Vec<Row>> as fn(F) -> _);
}
fn range(reader: Reader, lo: u64, hi: u64) {
    retain(move || worker(reader, lo, hi))
}
fn main() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(range as fn(_, _, _));
}
