#![forbid(unsafe_code)]
//! Offline models for seven plain request polls. Only the polls are compared.
//! Handler bodies are opaque past the frame layout that the polls copy.
#![allow(dead_code)]
#[path = "block_number.rs"]
pub mod node115_block_number_text;
mod block_query;
mod block_read;
mod request_poll;
use block_query::{BlockCore, StoredBlock, SystemTransactions};
use block_read::{BlockReader, BlockSelector as BlockNumberOrTag, BlockStore};
use request_poll::{serve, Reply, Response, Served};
use rpc::*;
use std::{future::Future, hint::black_box, pin::Pin, sync::Arc};

type B256 = [u8; 32];
impl Decode for BlockNumberOrTag {
    fn value() -> Self { black_box(BlockNumberOrTag::Latest) }
}

impl<T: Clone + 'static> Reply for Result<T, ErrorObject> {
    type Id = Id;
    type Payload = Payload<T>;
    type Response = MethodResponse;
    fn into_payload(self) -> Payload<T> {
        match self { Ok(v) => Payload::success(v), Err(e) => Payload::error(e) }
    }
    fn encode(id: Id, p: Payload<T>, limit: usize) -> MethodResponse { MethodResponse::response(id, p, limit) }
}
impl<T: Clone + 'static> Reply for Payload<T> {
    type Id = Id;
    type Payload = Payload<T>;
    type Response = MethodResponse;
    fn into_payload(self) -> Payload<T> { self }
    fn encode(id: Id, p: Payload<T>, limit: usize) -> MethodResponse { MethodResponse::response(id, p, limit) }
}
impl Response for MethodResponse {
    type Extensions = Extensions;
    fn with_extensions(self, e: Extensions) -> Self { MethodResponse::with_extensions(self, e) }
}

// Reply sizes and niche positions follow the copies made by the polls.
#[derive(Clone)]
pub struct Transaction { price: Option<u128>, rest: [u64; 66] }
#[derive(Clone)]
pub struct Receipt { price: Option<u128>, rest: [u64; 68] }

#[derive(Clone, Copy, Default)]
pub struct Options(bool, [u8; 16]);
#[derive(Clone)]
#[repr(C)]
pub struct Reader { prefix: Vec<u8>, shared: Arc<u64>, mode: bool }
#[repr(C)]
pub struct Store { indices: [u64; 14], reader: &'static Reader }
impl Drop for Store {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) { panic!() }
        black_box(self);
    }
}
pub enum Failure { Detail([u64; 3]), Missing, Other(Box<u64>) }
impl From<Failure> for ErrorObject {
    fn from(_: Failure) -> Self { black_box(None).unwrap() }
}
#[repr(C)]
pub struct Block(Core, Vec<[u64; 5]>, Vec<[u64; 36]>, [u64; 7]);
pub enum Core { V0([u64; 110]), V1([u64; 110]) }
impl Drop for Core {
    fn drop(&mut self) { black_box(self); }
}

pub struct Request([u64; 10]);
pub struct Pending(u64);
impl Drop for Pending {
    fn drop(&mut self) {
        if black_box(self.0) == 1 { panic!("release") }
        black_box(&mut self.0);
    }
}
async fn fetch(reader: Reader, req: [u64; 5]) -> Result<Block, Failure> {
    black_box((reader, req));
    let g = Pending(black_box(0));
    std::future::poll_fn(|cx| { black_box(cx); black_box(std::task::Poll::Ready(())) }).await;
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
    fn read_block(self, n: u64, e: Options) -> impl Future<Output = Result<Block, Failure>> { read(self, n, e) }
}
impl BlockStore for Store {
    type Reader = Reader;
    type Error = ErrorObject;
    fn reader(&self) -> &Reader { self.reader }
}
impl StoredBlock for Block {
    type Core = Core;
    type Receipts = Vec<[u64; 36]>;
    fn into_core(self) -> Core { self.0 }
    fn into_parts(self) -> (Core, Self::Receipts) { (self.0, self.2) }
}
impl BlockCore for Core {
    type Error = ErrorObject;
    type FullBlock = Core;
    type Transaction = Transaction;
    fn transaction(self, i: u64) -> Result<Option<Transaction>, ErrorObject> { black_box((self, i)); black_box(Ok(None)) }
    fn block(self, full: bool) -> Result<Core, ErrorObject> { black_box(full); black_box(Ok(self)) }
    fn transaction_count(&self) -> u64 { black_box(self); black_box(0) }
}
impl SystemTransactions<Block> for u64 {
    type Error = ErrorObject;
    type Output = Vec<u64>;
    fn system_transactions(&self, h: Core, v: Vec<[u64; 36]>) -> Vec<u64> { black_box((self, h, v)); black_box(Vec::new()) }
}
impl Store {
    fn position(&self, h: &B256) -> Option<(u64, u64)> { black_box((self, h)); black_box(Some((0, 0))) }
    fn block_height(&self, h: B256) -> Option<u64> { black_box((self, h)); black_box(Some(0)) }
}

pub struct Server(u64, support::Server);
impl Server {
    fn acquire_store(&self, ext: &Extensions) -> Result<(Store, Options), ErrorObject> {
        black_box((self, ext));
        static READER: std::sync::LazyLock<Reader> = std::sync::LazyLock::new(|| Reader { prefix: Vec::new(), shared: Arc::new(0), mode: false });
        black_box(Ok((Store { indices: [0; 14], reader: &READER }, Options::default())))
    }
    fn handle(&self) -> u64 { black_box(self.0) }
    async fn count_by_number(&self, tag: BlockNumberOrTag, ext: &Extensions) -> Result<Option<[u64; 4]>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        block_query::count(&s, tag, self.handle(), o).await
    }
    async fn system_by_number(&self, tag: BlockNumberOrTag, ext: &Extensions) -> Result<Option<Vec<u64>>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        block_query::system(&s, tag, &self.0, self.handle(), o).await
    }
    async fn count_by_hash(&self, hash: B256, ext: &Extensions) -> Result<Option<[u64; 4]>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        count_at(hash, &s, self.handle(), o).await
    }
    async fn system_by_hash(&self, hash: B256, ext: &Extensions) -> Result<Option<Vec<u64>>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        system_at(hash, &s, &self.0, self.handle(), o).await
    }
    async fn transaction_by_hash(&self, hash: B256, ext: &Extensions) -> Result<Option<Transaction>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        let h = self.handle();
        transaction_at(&s, hash, h, o).await
    }
    async fn receipt_by_hash(&self, hash: B256, ext: &Extensions) -> Result<Option<Receipt>, ErrorObject> {
        let (s, o) = self.acquire_store(ext)?;
        let h = self.handle();
        receipt_at(&s, hash, h, o).await
    }
}
async fn count_at(hash: B256, s: &Store, h: u64, o: Options) -> Result<Option<[u64; 4]>, ErrorObject> {
    let Some(n) = s.block_height(hash) else { return Ok(None) };
    block_query::count(s, BlockNumberOrTag::Number(n), h, o).await
}
async fn system_at(hash: B256, s: &Store, c: &u64, h: u64, o: Options) -> Result<Option<Vec<u64>>, ErrorObject> {
    let Some(n) = s.block_height(hash) else { return Ok(None) };
    block_query::system(s, BlockNumberOrTag::Number(n), c, h, o).await
}
async fn transaction_at(s: &Store, hash: B256, h: u64, o: Options) -> Result<Option<Transaction>, ErrorObject> {
    let Some((n, i)) = s.position(&{ hash }) else { return Ok(None) };
    block_query::transaction(s, BlockNumberOrTag::Number(n), i, h, o).await
}
/// One more word than the block read needs is live here. Which word is unknown.
async fn receipt_at(s: &Store, hash: B256, h: u64, o: Options) -> Result<Option<Receipt>, ErrorObject> {
    let Some((n, i)) = s.position(&{ hash }) else { return Ok(None) };
    let block = block_read::read_by_number(s, BlockNumberOrTag::Number(n), h, o).await?;
    black_box((block, i, n));
    black_box(Ok(None))
}

type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, ErrorObject>> + 'a>>;
type Register = fn(Params, Id, Arc<Server>, Extensions, usize) -> Served<MethodResponse>;
macro_rules! method {
    ($method:ident, $out:ty, $arg:ident: $ty:ident) => {
        mod $method {
            use super::*;
            struct ParamsObject { $arg: $ty }
            impl Decode for ParamsObject {
                fn value() -> Self { ParamsObject { $arg: <$ty>::value() } }
            }
            trait Api { fn $method<'a>(&'a self, ext: &'a Extensions, $arg: $ty) -> Call<'a, $out>; }
            impl Api for Server {
                fn $method<'a>(&'a self, ext: &'a Extensions, $arg: $ty) -> Call<'a, $out> { Box::pin(Server::$method(self, $arg, ext)) }
            }
            pub fn register(params: Params, id: Id, server: Arc<Server>, ext: Extensions, limit: usize) -> Served<MethodResponse> {
                serve(params, id, server, ext, limit, |params: Params, server: Arc<Server>, ext: Extensions| async move {
                    let $arg = decode_arguments!(params, Payload, log_fail_parse, log_fail_parse_as_object, $arg: $ty);
                    Reply::into_payload(Api::$method(server.as_ref(), &ext, $arg).await)
                })
            }
        }
    };
}
method!(count_by_number, Option<[u64; 4]>, number: BlockNumberOrTag);
method!(system_by_number, Option<Vec<u64>>, number: BlockNumberOrTag);
method!(count_by_hash, Option<[u64; 4]>, hash: B256);
method!(system_by_hash, Option<Vec<u64>>, hash: B256);
method!(transaction_by_hash, Option<Transaction>, hash: B256);
method!(receipt_by_hash, Option<Receipt>, hash: B256);

pub fn entry() {
    let methods: [Register; 6] = [
        count_by_number::register, system_by_number::register, count_by_hash::register,
        system_by_hash::register, transaction_by_hash::register, receipt_by_hash::register,
    ];
    for method in methods { black_box(method); }
}
