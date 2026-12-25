//! RE-011 #3922. Independent Rust receipt handler models for Linux x86-64 node 115.
//! Only the generated Server poll functions are measured. The fixture never runs.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use alloy_eips::eip1898::{BlockId, BlockNumberOrTag as Tag};
use api::*;
use once_cell::sync::OnceCell;
use std::future::Future;
use std::hint::black_box;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Default)]
struct Db(u64);
impl Drop for Db {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
#[derive(Clone, Default)]
struct Table {
    prefix: Vec<u8>,
    db: Arc<Db>,
    flag: bool,
}
#[repr(C)]
#[derive(Default)]
struct Store {
    by_tx: Table,
    by_hash: Table,
    blocks: Table,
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
#[derive(Clone)]
pub struct Input {
    logs: Vec<Log>,
    gas: u64,
    status: bool,
    kind: u8,
}
impl From<Input> for Row {
    fn from(x: Input) -> Row {
        Row {
            logs: x.logs,
            gas: x.gas,
            status: x.status,
            kind: x.kind,
        }
    }
}
struct HeaderAndHash {
    header: Header,
    seal: OnceCell<B256>,
}
pub struct Sealed {
    head: HeaderAndHash,
    body: BlockBody<Tx>,
}
impl Sealed {
    #[inline(always)]
    fn hash(&self) -> B256 {
        *self.head.seal.get_or_init(|| self.head.header.hash_slow())
    }
    #[inline(always)]
    fn into_body(self) -> BlockBody<Tx> {
        self.body
    }
}
// Destruction witnesses for unused block fields, adapted from the MIT
// RE-011-i3922-store-projections harness. The private field types are unknown.
pub enum CustomTx {
    Legacy {
        input: bytes::Bytes,
        a: bytes::Bytes,
        b: bytes::Bytes,
        pad: [u64; 15],
    },
    Eip2930 {
        input: bytes::Bytes,
        a: bytes::Bytes,
        b: bytes::Bytes,
        access: Vec<([u8; 20], Vec<[u8; 32]>)>,
        pad: [u64; 12],
    },
    Eip1559 {
        input: bytes::Bytes,
        a: bytes::Bytes,
        b: bytes::Bytes,
        access: Vec<([u8; 20], Vec<[u8; 32]>)>,
        pad: [u64; 12],
    },
    Eip4844 {
        input: bytes::Bytes,
        a: bytes::Bytes,
        b: bytes::Bytes,
        access: Vec<([u8; 20], Vec<[u8; 32]>)>,
        blobs: Vec<[u8; 32]>,
        pad: [u64; 9],
    },
    Eip7702 {
        input: bytes::Bytes,
        a: bytes::Bytes,
        b: bytes::Bytes,
        access: Vec<([u8; 20], Vec<[u8; 32]>)>,
        auth: Vec<[u8; 100]>,
        pad: [u64; 9],
    },
}
pub struct T120 {
    pub tx: CustomTx,
    pub logs: Option<Vec<Log>>,
    pub pad: [u64; 5],
}
pub struct T38 {
    pub head: [u64; 3],
    pub node: Node,
}
pub struct E58 {
    pub a: bytes::Bytes,
    pub b: Vec<u8>,
    pub c: Vec<u8>,
    pub pad: u64,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct K40 {
    pub b: bytes::Bytes,
    pub x: u64,
}
pub enum A48 {
    WithBytes(u64, bytes::Bytes),
    Other([u64; 5]),
}
pub enum Node {
    Map(std::collections::BTreeMap<K40, A48>),
    Deque(std::collections::VecDeque<E58>),
}
pub enum Tail {
    Map(std::collections::BTreeMap<u64, Node>),
    Deque(std::collections::VecDeque<T38>),
}
pub struct Block {
    pub header: Sealed,
    pub receipts: Vec<Input>,
    pub rc: Vec<T120>,
    pub tail: Tail,
    pub extra: [u64; 3],
}
// Retain an opaque reader of the observed size and unwind behavior. The
// reader, store and lookup helper bodies are outside both compared polls.
struct Leaf([u64; 10]);
impl Drop for Leaf {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
impl Future for Leaf {
    type Output = Result<Block, ReaderFailure>;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        black_box((self, cx));
        if black_box(false) {
            panic!()
        }
        black_box(Poll::Pending)
    }
}
async fn fetch(
    prefix: Vec<u8>,
    handle: (Arc<Db>, bool),
    n: u64,
    ip: Option<IpAddr>,
) -> Result<Block, ReaderFailure> {
    black_box((&prefix, &handle, n, ip));
    let r = Leaf(black_box([n; 10])).await;
    black_box(&prefix);
    r
}
impl Table {
    #[inline(never)]
    #[track_caller]
    fn block_height(&self, hash: &B256) -> Option<u64> {
        black_box((self, hash, std::panic::Location::caller()));
        if black_box(false) {
            panic!()
        }
        black_box(Some(0))
    }
    #[inline(never)]
    #[track_caller]
    fn position(&self, hash: &B256) -> Option<(u64, u64)> {
        black_box((self, hash, std::panic::Location::caller()));
        if black_box(false) {
            panic!()
        }
        black_box(Some((0, 0)))
    }
}
fn height(tag: Tag, latest: u64) -> Option<u64> {
    match tag {
        Tag::Latest | Tag::Finalized | Tag::Safe => Some(latest),
        Tag::Earliest => Some(0),
        Tag::Pending => None,
        Tag::Number(n) => Some(n),
    }
}
include!("evm_rpc/src/evm_store.rs");

#[repr(C)]
struct Server {
    prefix: [u8; 0x3d8],
    client: u64,
}
#[inline(never)]
fn latest(client: u64) -> u64 {
    if black_box(false) {
        panic!()
    }
    black_box(client)
}
include!("evm_rpc/src/evm_rpc.rs");

const _: () = {
    assert!(size_of::<Table>() == 40);
    assert!(size_of::<Store>() == 120);
    assert!(size_of::<Block>() == 0x3e0);
    assert!(size_of::<Sealed>() == 0x378);
    assert!(size_of::<Header>() == 0x300);
    assert!(size_of::<Tx>() == 0x150);
    assert!(size_of::<Reply>() == 0x240);
    assert!(size_of::<TransactionMeta>() == 120);
    assert!(size_of::<Input>() == 40);
    assert!(size_of::<Row>() == 40);
    assert!(size_of::<Log>() == 80);
    assert!(size_of::<Error>() == 56);
    assert!(size_of::<StoreError>() == 96);
};
// Address-taking roots materialize the futures and their vtables.
fn emit<'a, T: 'a>(f: impl Future<Output = T> + Send + 'a) {
    drop(black_box(
        Box::pin(f) as Pin<Box<dyn Future<Output = T> + Send + 'a>>
    ));
}
#[inline(never)]
fn use_drop<T>(v: T) {
    black_box(&v);
}
// Keep the generic drop entry points live as they would be in the larger crate.
fn main() {
    macro_rules! drop_root {
        ($($type:ty),*$(,)?)=>{$(
            black_box(std::ptr::drop_in_place::<$type> as unsafe fn(*mut _));
        )*};
    }
    drop_root!(CustomTx, Vec<CustomTx>, Option<CustomTx>, Box<CustomTx>);
    black_box(use_drop::<Vec<T38>> as fn(Vec<T38>));
    black_box(use_drop::<Box<[T38]>> as fn(Box<[T38]>));
    black_box(use_drop::<std::collections::btree_map::IntoIter<u64, Node>> as fn(_));
    black_box(use_drop::<std::collections::BTreeMap<u64, Node>> as fn(_));
    let s = black_box(Server {
        prefix: [0; 0x3d8],
        client: 0,
    });
    let h = black_box(B256::ZERO);
    let ip = black_box(Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
    let store = black_box(Store::default());
    emit(s.block_handler(black_box(None), &0));
    emit(s.tx_handler(h, &0));
    emit(store.block_at(Tag::Latest, 0, ip));
    emit(fetch(Vec::new(), (Arc::new(Db(0)), false), 0, ip));
    let _ = black_box(store.by_tx.position(&h));
    let _ = black_box(store.by_hash.block_height(&h));
}
