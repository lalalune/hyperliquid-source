#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use std::sync::Arc;

// Model of the node-runtime async fn whose future 0x2ae27c0 (node/src/evm_kvs.rs) drops at 0x2aadf50:
// unresumed it owns a nullable boxed slice, an Arc of a type from another crate and 32 bytes of Copy data;
// at its only await it holds a tokio JoinHandle of the task those values move into.
type Shared = std::sync::Mutex<Vec<u8>>;
type Pad = [u64; 4];

pub async fn run(name: Option<Box<str>>, a: Arc<Shared>, pad: Pad) -> usize {
    let h = tokio::spawn(async move { a.lock().unwrap().len() + pad[0] as usize + name.map_or(0, |n| n.len()) });
    h.await.unwrap_or(0)
}

fn main() {
    let a: Arc<Shared> = Arc::new(black_box(Default::default()));
    let n: Option<Box<str>> = black_box(Some("x".into()));
    let pad: Pad = black_box(Pad::default());
    keep(run(n, a, pad));
}

fn keep<T>(t: T) {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
    drop(black_box(Box::new(t)));
}
