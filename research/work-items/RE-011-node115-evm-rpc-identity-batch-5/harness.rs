#![forbid(unsafe_code)]
//! Offline ABI models. Only the nine handler destructors are compared.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: std::alloc::System = std::alloc::System;
use std::{future::Future, hint::black_box, pin::Pin, sync::Arc};
#[derive(Clone, Copy, Default)]
struct Options(bool, [u8; 16]);
mod block_read;
use block_read::{BlockReader, BlockSelector as Tag, BlockStore};
#[derive(Clone)]
#[repr(C)]
struct Reader {
    prefix: Vec<u8>,
    shared: Arc<u64>,
    mode: bool,
}
#[repr(C)]
struct Store {
    indices: [u64; 14],
    reader: &'static Reader,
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
#[repr(C)]
struct Block(Core, Vec<[u64; 5]>, Vec<[u64; 36]>, [u64; 7]);
enum Core {
    V0([u64; 110]),
    V1([u64; 110]),
}
impl Drop for Core {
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
        self.reader
    }
}
mod block_query;
use block_query::{BlockCore, StoredBlock, SystemTransactions};
mod transaction;
use transaction::*;

impl StoredBlock for Block {
    type Core = Core;
    type Receipts = Vec<[u64; 36]>;
    fn into_core(self) -> Core {
        self.0
    }
    fn into_parts(self) -> (Core, Self::Receipts) {
        (self.0, self.2)
    }
}
impl BlockCore for Core {
    type Error = StoreError;
    type FullBlock = Core;
    type Transaction = u64;
    fn transaction(self, i: u64) -> Result<Option<u64>, StoreError> {
        black_box(self);
        black_box(Ok(Some(i)))
    }
    fn block(self, full: bool) -> Result<Core, StoreError> {
        black_box(full);
        black_box(Ok(self))
    }
    fn transaction_count(&self) -> u64 {
        black_box(self);
        black_box(0)
    }
}
impl SystemTransactions<Block> for u64 {
    type Error = StoreError;
    type Output = Vec<u64>;
    fn system_transactions(&self, h: Core, v: Vec<[u64; 36]>) -> Vec<u64> {
        black_box((self, h, v));
        black_box(Vec::new())
    }
}
impl Drop for Store {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
impl TransactionStore for Store {
    type Handle = u64;
    type Response = Option<u64>;
    type Options = Options;
    type Error = StoreError;
    fn position(&self, h: &[u8; 32]) -> Option<(u64, u64)> {
        black_box((self, h));
        black_box(Some((0, 0)))
    }
    fn block_height(&self, h: [u8; 32]) -> Option<u64> {
        black_box((self, h));
        black_box(Some(0))
    }
    fn missing() -> Self::Response {
        None
    }
    fn by_number(
        &self,
        n: u64,
        i: u64,
        h: u64,
        o: Options,
    ) -> impl Future<Output = Result<Self::Response, Self::Error>> {
        block_query::transaction(self, Tag::Number(n), i, h, o)
    }
}
struct Server(u64);
impl TransactionServer for Server {
    type Store = Store;
    type AcquireError = StoreError;
    fn acquire_store(&self, id: u64) -> Result<(Store, Options), StoreError> {
        black_box((self, id));
        static READER: std::sync::LazyLock<Reader> = std::sync::LazyLock::new(|| Reader {
            prefix: Vec::new(),
            shared: Arc::new(0),
            mode: false,
        });
        black_box(Ok((
            Store {
                indices: [0; 14],
                reader: &READER,
            },
            Options::default(),
        )))
    }
    fn handle(&self) -> u64 {
        black_box(self.0)
    }
}
impl Server {
    async fn block_number(
        &self,
        tag: Tag,
        full: bool,
        id: &u64,
    ) -> Result<Option<Core>, StoreError> {
        let (s, o) = self.acquire_store(*id)?;
        block_query::block(&s, tag, self.handle(), full, o).await
    }
    async fn count_number(&self, tag: Tag, id: &u64) -> Result<Option<[u64; 4]>, StoreError> {
        let (s, o) = self.acquire_store(*id)?;
        block_query::count(&s, tag, self.handle(), o).await
    }
    async fn system_number(&self, tag: Tag, id: &u64) -> Result<Option<Vec<u64>>, StoreError> {
        let (s, o) = self.acquire_store(*id)?;
        block_query::system(&s, tag, &self.0, self.handle(), o).await
    }
    async fn transaction_number(
        &self,
        tag: Tag,
        i: u64,
        id: &u64,
    ) -> Result<Option<u64>, StoreError> {
        let (s, o) = self.acquire_store(*id)?;
        block_query::transaction(&s, tag, i, self.handle(), o).await
    }
    async fn block_hash(
        &self,
        hash: [u8; 32],
        full: bool,
        id: &u64,
    ) -> Result<Option<Core>, StoreError> {
        let (s, o) = self.acquire_store(*id)?;
        by_block_hash(hash, &s, self.handle(), full, o).await
    }
    async fn count_hash(&self, hash: [u8; 32], id: &u64) -> Result<Option<[u64; 4]>, StoreError> {
        let (s, o) = self.acquire_store(*id)?;
        by_count_hash(hash, &s, self.handle(), o).await
    }
    async fn system_hash(&self, hash: [u8; 32], id: &u64) -> Result<Option<Vec<u64>>, StoreError> {
        let (s, o) = self.acquire_store(*id)?;
        by_system_hash(hash, &s, &self.0, self.handle(), o).await
    }
}
async fn by_block_hash(
    hash: [u8; 32],
    s: &Store,
    h: u64,
    full: bool,
    o: Options,
) -> Result<Option<Core>, StoreError> {
    let Some(n) = s.block_height(hash) else {
        return Ok(None);
    };
    block_query::block(s, Tag::Number(n), h, full, o).await
}
async fn by_count_hash(
    hash: [u8; 32],
    s: &Store,
    h: u64,
    o: Options,
) -> Result<Option<[u64; 4]>, StoreError> {
    let Some(n) = s.block_height(hash) else {
        return Ok(None);
    };
    block_query::count(s, Tag::Number(n), h, o).await
}
async fn by_system_hash(
    hash: [u8; 32],
    s: &Store,
    c: &u64,
    h: u64,
    o: Options,
) -> Result<Option<Vec<u64>>, StoreError> {
    let Some(n) = s.block_height(hash) else {
        return Ok(None);
    };
    block_query::system(s, Tag::Number(n), c, h, o).await
}
fn emit<'a, T: 'a>(f: impl Future<Output = T> + 'a) {
    drop(black_box(
        Box::pin(f) as Pin<Box<dyn Future<Output = T> + 'a>>
    ));
}
fn main() {
    let s = black_box(Server(1));
    let t = black_box(Tag::Latest);
    let h = black_box([0; 32]);
    emit(s.block_number(t, true, &0));
    emit(s.count_number(t, &0));
    emit(s.system_number(t, &0));
    emit(s.transaction_number(t, 0, &0));
    emit(s.block_hash(h, false, &0));
    emit(s.count_hash(h, &0));
    emit(s.system_hash(h, &0));
    emit(transaction_by_hash(&s, h, &0));
    emit(transaction_by_block_hash(&s, h, 0, &0));
    let (store, o) = s.acquire_store(1).unwrap_or_else(|_| panic!());
    emit(read(store.reader.clone(), 1, o));
}
