#![forbid(unsafe_code)]
//! Offline ABI models. Only the generic block_read poll is compared.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: std::alloc::System = std::alloc::System;
use std::{future::Future, hint::black_box, pin::Pin, sync::Arc};
#[derive(Clone, Copy, Default)]
struct Options(bool, [u8; 16]);
mod block_read;
use block_read::{read_by_number, BlockReader, BlockSelector as Tag, BlockStore};
#[derive(Clone)]
#[repr(C)]
struct Reader {
    prefix: Vec<u8>,
    shared: Arc<u64>,
    mode: bool,
}
#[repr(C)]
struct Store {
    indices: [u64; 10],
    reader: Reader,
}
// Model the 32-byte payload shifted from +8 to +24 on the error arm.
enum Failure {
    Detail([u64; 3]),
    Missing,
    Other(Box<u64>),
}
#[repr(u8, align(16))]
enum StoreError {
    Payload([u8; 80]),
    Text(String),
    Failure(Failure) = 39,
}
impl From<Failure> for StoreError {
    fn from(e: Failure) -> Self {
        Self::Failure(e)
    }
}
enum Block {
    V0([u64; 123]),
    V1([u64; 123]),
}
impl Drop for Block {
    fn drop(&mut self) {
        black_box(self);
    }
}

// Model the nested future layout and its unwind-capable cleanup.
struct Request([u64; 10]);
struct Pending(u64);
impl Drop for Pending {
    fn drop(&mut self) {
        if black_box(self.0) == 1 {
            panic!("release")
        }
        black_box(&mut self.0);
    }
}
async fn fetch(reader: Reader, req: [u64; 5]) -> Result<Block, Failure> {
    black_box((reader, req));
    let g = Pending(black_box(0));
    std::future::poll_fn(|cx| {
        black_box(cx);
        black_box(std::task::Poll::Ready(()))
    })
    .await;
    black_box(g.0);
    black_box(Err(Failure::Other(Box::new(0))))
}
async fn read(reader: Reader, height: u64, extra: Options) -> Result<Block, Failure> {
    let held = black_box(Vec::<u8>::new());
    let req = black_box(Request([height; 10]));
    black_box(extra);
    let b = fetch(reader, [req.0[0]; 5]).await;
    black_box(&held);
    b
}
impl BlockReader for Reader {
    type Options = Options;
    type Failure = Failure;
    type Block = Block;
    fn read_block(self, n: u64, e: Options) -> impl Future<Output = Result<Block, Failure>> {
        read(self, n, e)
    }
}
impl BlockStore for Store {
    type Reader = Reader;
    type Error = StoreError;
    fn reader(&self) -> &Reader {
        &self.reader
    }
}
async fn lookup(store: &Store, tag: Tag) -> Result<Option<Block>, StoreError> {
    let v = read_by_number(store, tag, 0, Options::default()).await;
    black_box(v)
}
async fn check_present(store: &Store, tag: Tag) -> bool {
    black_box(read_by_number(store, tag, 1, Options::default()).await).is_ok()
}
fn main() {
    let s = black_box(Store {
        indices: [0; 10],
        reader: Reader {
            prefix: Vec::new(),
            shared: Arc::new(0),
            mode: false,
        },
    });
    let _: Pin<Box<dyn Future<Output = Result<Option<Block>, StoreError>> + '_>> =
        black_box(Box::pin(lookup(&s, black_box(Tag::Latest))));
    let _: Pin<Box<dyn Future<Output = bool> + '_>> =
        black_box(Box::pin(check_present(&s, black_box(Tag::Pending))));
    let _: Pin<Box<dyn Future<Output = Result<Block, Failure>>>> =
        black_box(Box::pin(read(s.reader, 0, Options::default())));
}
