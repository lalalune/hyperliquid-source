// MIT. Sizing control based on the previous blocking guard harness.
#[global_allocator]
static ALLOC: adapter::Jemalloc = adapter::Jemalloc;
use std::hint::black_box;
use std::sync::Arc;
use tokio::task::JoinHandle;

#[repr(C)]
struct Row {
    #[cfg(niche)]
    first: Option<u64>,
    receipts: Vec<String>,
    system: Vec<String>,
    #[cfg(not(niche))]
    payload: [u64;118],
    #[cfg(niche)]
    payload: [u64;116],
}
#[derive(Debug)]
enum ReadError {
    Invalid(u64),
    Limit(u64),
    Join(Box<dyn std::error::Error + Send + Sync>),
    Rocks(String),
    Decode(String),
}
type Output = Result<Row, ReadError>;
#[derive(Clone)]
struct Reader { prefix: Vec<u8>, db: Arc<u64>, kind: u8 }

#[inline(never)]
fn point(r: Reader, n: u64) -> Output {
    assert!(black_box(r.kind) < 4);
    black_box((&r.prefix, &r.db));
    Err(ReadError::Invalid(n))
}
#[inline(never)]
fn read(r: Reader, n: u64) -> JoinHandle<Output> {
    tokio::task::spawn_blocking(move || point(r, n))
}
struct Buffer([u64;123]);
impl Drop for Buffer {
    #[inline(never)]
    fn drop(&mut self) { black_box(&self.0); }
}
impl Buffer {
    #[inline(never)]
    fn work(self) -> String { black_box(self.0[0]).to_string() }
}
#[inline(never)]
fn long(n: u64) -> JoinHandle<String> {
    let body = Buffer([n;123]);
    tokio::task::spawn_blocking(move || body.work())
}

fn main() {
    #[cfg(typed)]
    black_box(read as fn(_, _) -> _);
    #[cfg(buffer)]
    black_box(long as fn(_) -> _);
}

#[cfg(niche)]
const _: () = {
    assert!(size_of::<Row>() == 0x3e0);
    assert!(size_of::<Output>() == 0x3e0);
    assert!(size_of::<Result<Output, tokio::task::JoinError>>() == 0x3e0);
};
