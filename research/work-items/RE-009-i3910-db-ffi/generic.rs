#![allow(dead_code)]
use std::sync::Arc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Three {
    A,
    B,
    C,
}

type Pair = (Three, Arc<tokio::sync::Semaphore>);
pub type Cell = Option<Option<Pair>>;
#[no_mangle]
pub fn discard_cell(value: Cell) {
    drop(value);
}
#[no_mangle]
pub fn cell_fn() -> unsafe fn(*mut Cell) {
    std::ptr::drop_in_place::<Cell>
}

struct E;
impl serde::de::Expected for E {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("i32")
    }
}
#[no_mangle]
pub fn expected() -> &'static dyn serde::de::Expected {
    &E
}
#[no_mangle]
pub fn signed(n: &str) -> Result<i32, serde::de::value::Error> {
    serde::Deserialize::deserialize(serde::de::value::StrDeserializer::new(n))
}

type Output = Vec<([String; 41], u64)>;
#[no_mangle]
pub fn spawn(rows: (Vec<u8>, Arc<rocksdb::DB>, [u64; 3])) -> tokio::task::JoinHandle<Output> {
    tokio::task::spawn_blocking(move || {
        std::hint::black_box(rows);
        Vec::new()
    })
}
#[no_mangle]
pub fn error(e: &tokio::task::JoinError) -> String {
    format!("{e}")
}
