#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room MIT candidate for node #115 FDE 0x2a0bf50 (evm_store.rs:488).
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
#[derive(Clone, Copy)]
pub enum BlockTag { Latest, Finalized, Safe, Earliest, Pending, Number(u64) }
#[derive(Clone, Copy, Default)]
pub struct Extra17(pub bool, pub [u8; 16]);
pub struct Db { pub x: u64 }
#[repr(C)]
pub struct Store { pub pad: [u64; 10], pub bytes: Vec<u8>, pub handle: Handle }
#[derive(Clone)]
pub struct Handle { pub db: Arc<Db>, pub flag: u8 }
pub enum Block { A([u64; 123]), B([u64; 123]) }
#[inline(never)]
fn mk_block(v: u64) -> Result<Block, E32> { std::hint::black_box(Ok(Block::A([v; 123]))) }
#[repr(C)]
pub struct E32 { pub a: u64, pub b: u8, pub c: u64, pub d: u8 }
macro_rules! def_store_err96 {
    ($($v:ident),*) => {
        #[repr(align(16))]
        pub enum StoreErr { Payload([u8; 80]), StringPayload(String), $($v,)* E39(E32) }
    };
}
def_store_err96!(E02, E03, E04, E05, E06, E07, E08, E09, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32x, E33, E34, E35, E36, E37, E38);
pub struct Leaf { pub buf: [u64; 10] }
impl Drop for Leaf {
    #[inline(never)]
    fn drop(&mut self) { if std::hint::black_box(false) { panic!("leaf drop"); } std::hint::black_box(&mut self.buf); }
}
impl Future for Leaf {
    type Output = Result<Block, E32>;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let b = std::hint::black_box(&self.buf);
        if b[0] == 7 { std::hint::black_box(cx.waker()); return Poll::Pending; }
        Poll::Ready(std::hint::black_box(mk_block(b[1])))
    }
}
#[inline(never)]
fn make_leaf(bytes: &[u8], h: &Handle, n: u64, extra: Extra17) -> Leaf {
    std::hint::black_box((bytes, h, n, extra));
    Leaf { buf: std::hint::black_box([n; 10]) }
}
pub async fn fetch_block(bytes: Vec<u8>, h: Handle, n: u64, extra: Extra17) -> Result<Block, E32> {
    let r = make_leaf(&bytes, &h, n, extra).await;
    std::hint::black_box(&bytes);
    r
}
pub async fn get_block_at(store: &Store, tag: BlockTag, latest: u64, extra: Extra17) -> Result<Option<Block>, StoreErr> {
    let n = match tag {
        BlockTag::Latest | BlockTag::Finalized | BlockTag::Safe => latest,
        BlockTag::Earliest => 0,
        BlockTag::Pending => return Ok(None),
        BlockTag::Number(n) => n,
    };
    fetch_block(store.bytes.clone(), Handle { db: store.handle.db.clone(), flag: store.handle.flag }, n, extra).await.map(Some).map_err(StoreErr::E39)
}
pub async fn caller_a(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 1, Extra17::default()).await { Ok(Some(_)) => 1, Ok(None) => 2, Err(_) => 3 }
}
pub async fn caller_b(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 2, Extra17(true, [3; 16])).await { Ok(Some(Block::B(_))) => 1, Ok(_) => 2, Err(_) => 4 }
}
pub async fn caller_c(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 3, Extra17::default()).await { Ok(Some(Block::A(..))) => 9, Ok(_) => 2, Err(_) => 5 }
}
pub async fn other_fetch(store: &Store) -> usize {
    match fetch_block(store.bytes.clone(), store.handle.clone(), 4, Extra17::default()).await { Ok(_) => 1, Err(_) => 7 }
}
fn drive<F: Future<Output = usize>>(f: F) -> usize {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(std::hint::black_box(Waker::noop()));
    match f.as_mut().poll(&mut cx) { Poll::Ready(v) => v, Poll::Pending => 0 }
}
fn main() {
    let store = Store { pad: [0; 10], bytes: vec![1, 2, 3], handle: Handle { db: Arc::new(Db { x: 1 }), flag: 1 } };
    let tag = std::hint::black_box(BlockTag::Number(5));
    let r = drive(caller_a(&store, tag)) + drive(caller_b(&store, tag)) + drive(caller_c(&store, tag)) + drive(other_fetch(&store));
    std::hint::black_box(r);
}
