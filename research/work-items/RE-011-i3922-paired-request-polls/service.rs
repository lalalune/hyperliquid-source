#![forbid(unsafe_code)]
//! MIT. Adapted from RE-011-node115-evm-rpc-identity-batch-7/harness.rs.
//! Four block and indexed transaction futures. Only the outer polls are compared.
//! Handler bodies are opaque past the frame layout that the polls copy.
#![allow(dead_code)]
mod block_query;
pub mod block_read;
#[path = "block_number.rs"]
pub mod node115_block_number_text;

use block_query::{BlockCore, StoredBlock};
use block_read::{BlockReader, BlockSelector as BlockNumberOrTag, BlockStore};

use rpc::*;
use std::{future::Future, hint::black_box, pin::Pin, sync::Arc};

pub type B256 = [u8; 32];
impl Decode for BlockNumberOrTag {
    fn value() -> Self {
        black_box(BlockNumberOrTag::Latest)
    }
}

// Reply sizes and niche positions follow the copies made by the polls.
#[derive(Clone)]
pub struct Transaction {
    price: Option<u128>,
    rest: [u64; 66],
}
#[derive(Clone, Copy, Default)]
pub struct Options(bool, [u8; 16]);
#[derive(Clone)]
#[repr(C)]
pub struct Reader {
    prefix: Vec<u8>,
    shared: Arc<u64>,
    mode: bool,
}
#[repr(C)]
pub struct Store {
    indices: [u64; 14],
    reader: &'static Reader,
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
pub enum Failure {
    Detail([u64; 3]),
    Missing,
    Other(Box<u64>),
}
impl From<Failure> for ErrorObject {
    fn from(_: Failure) -> Self {
        black_box(None).unwrap()
    }
}
#[repr(C)]
pub struct Block(Core, Vec<[u64; 5]>, Vec<[u64; 36]>, [u64; 7]);
pub enum Core {
    V0([u64; 110]),
    V1([u64; 110]),
}
impl Drop for Core {
    fn drop(&mut self) {
        black_box(self);
    }
}

pub struct Request([u64; 10]);
pub struct Pending(u64);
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
    type Error = ErrorObject;
    fn reader(&self) -> &Reader {
        self.reader
    }
}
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
    type Error = ErrorObject;
    type FullBlock = Full;
    type Transaction = Transaction;
    fn transaction(self, i: u64) -> Result<Option<Transaction>, ErrorObject> {
        black_box((self, i));
        black_box(Ok(None))
    }
    fn block(self, full: bool) -> Result<Full, ErrorObject> {
        black_box((full, self));
        black_box(Ok(Full {
            tag: None,
            data: [0; 118],
        }))
    }
    fn transaction_count(&self) -> u64 {
        black_box(self);
        black_box(0)
    }
}
impl Store {
    fn block_height(&self, h: B256) -> Option<u64> {
        black_box((self, h));
        black_box(Some(0))
    }
}

pub struct Server(u64, support::Server);
impl Server {
    fn acquire_store(&self, ext: &Extensions) -> Result<(Store, Options), ErrorObject> {
        black_box((self, ext));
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

pub type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, ErrorObject>> + 'a>>;

#[derive(Clone)]
pub struct Full {
    tag: Option<u64>,
    data: [u64; 118],
}
pub type Index = u64;
impl Server {
    async fn block_number(
        &self,
        tag: BlockNumberOrTag,
        full: bool,
        ext: &Extensions,
    ) -> Result<Option<Full>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        block_query::block(&s, tag, self.handle(), full, o).await
    }
    async fn block_hash(
        &self,
        hash: B256,
        full: bool,
        ext: &Extensions,
    ) -> Result<Option<Full>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        block_at(hash, &s, self.handle(), full, o).await
    }
    async fn tx_number(
        &self,
        tag: BlockNumberOrTag,
        i: Index,
        ext: &Extensions,
    ) -> Result<Option<Transaction>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        block_query::transaction(&s, tag, i, self.handle(), o).await
    }
    async fn tx_hash(
        &self,
        hash: B256,
        i: Index,
        ext: &Extensions,
    ) -> Result<Option<Transaction>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        tx_at(hash, &s, i, self.handle(), o).await
    }
}
async fn block_at(
    hash: B256,
    s: &Store,
    h: u64,
    full: bool,
    o: Options,
) -> Result<Option<Full>, ErrorObject> {
    let Some(n) = s.block_height(hash) else {
        return Ok(None);
    };
    block_query::block(s, BlockNumberOrTag::Number(n), h, full, o).await
}
async fn tx_at(
    hash: B256,
    s: &Store,
    i: Index,
    h: u64,
    o: Options,
) -> Result<Option<Transaction>, ErrorObject> {
    let Some(n) = s.block_height(hash) else {
        return Ok(None);
    };
    block_query::transaction(s, BlockNumberOrTag::Number(n), i, h, o).await
}

impl Server {
    pub fn spawn_bn<'a>(
        &'a self,
        ext: &'a Extensions,
        n: BlockNumberOrTag,
        f: bool,
    ) -> Call<'a, Option<Full>> {
        Box::pin(self.block_number(n, f, ext))
    }
    pub fn spawn_bh<'a>(&'a self, ext: &'a Extensions, n: B256, f: bool) -> Call<'a, Option<Full>> {
        Box::pin(self.block_hash(n, f, ext))
    }
    pub fn spawn_tn<'a>(
        &'a self,
        ext: &'a Extensions,
        n: BlockNumberOrTag,
        f: Index,
    ) -> Call<'a, Option<Transaction>> {
        Box::pin(self.tx_number(n, f, ext))
    }
    pub fn spawn_th<'a>(
        &'a self,
        ext: &'a Extensions,
        n: B256,
        f: Index,
    ) -> Call<'a, Option<Transaction>> {
        Box::pin(self.tx_hash(n, f, ext))
    }
}
