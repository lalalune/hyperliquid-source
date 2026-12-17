#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room MIT poll models. Keep async opening braces at the recovered panic coordinates.
use mylib::*;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
#[derive(Clone, Copy)]
pub enum BlockTag {
    Latest,
    Finalized,
    Safe,
    Earliest,
    Pending,
    Number(u64),
}
#[derive(Clone, Copy, Default)]
pub struct Extra17(pub bool, pub [u8; 16]);
pub struct Db {
    pub x: u64,
}
#[repr(C)]
pub struct Store {
    pub pad: [u64; 10],
    pub bytes: Vec<u8>,
    pub handle: Handle,
}
#[derive(Clone)]
pub struct Handle {
    pub db: Arc<Db>,
    pub flag: u8,
}
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: bytes::Bytes,
}
pub struct T28 {
    pub logs: Vec<Log>,
    pub gas: u64,
    pub ok: bool,
}
pub enum Tx {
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
    pub tx: Tx,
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
    pub header: ABlock,
    pub txs: Vec<T28>,
    pub rc: Vec<T120>,
    pub tail: Tail,
    pub extra: [u64; 3],
}
impl Block {
    pub fn into_header(self) -> ABlock {
        self.header
    }
}
#[inline(never)]
fn mk_block(v: u64) -> Result<Block, E32> {
    std::hint::black_box(Ok(Block {
        header: ABlock {
            header: AHeader {
                opt: Some(v),
                pad1: [v; 6],
                extra_data: bytes::Bytes::new(),
                rest: [v; 84],
            },
            seal: [v; 6],
            body: ABody {
                transactions: Vec::new(),
                ommers: Vec::new(),
                withdrawals: None,
            },
        },
        txs: Vec::new(),
        rc: Vec::new(),
        tail: Tail::Map(Default::default()),
        extra: [v; 3],
    }))
}
pub struct Leaf {
    pub buf: [u64; 10],
}
impl Drop for Leaf {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!("leaf drop");
        }
        std::hint::black_box(&mut self.buf);
    }
}
impl Future for Leaf {
    type Output = Result<Block, E32>;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let b = std::hint::black_box(&self.buf);
        if b[0] == 7 {
            std::hint::black_box(cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(std::hint::black_box(mk_block(b[1])))
    }
}
#[inline(never)]
fn make_leaf(bytes: &[u8], h: &Handle, n: u64, extra: Extra17) -> Leaf {
    std::hint::black_box((bytes, h, n, extra));
    Leaf {
        buf: std::hint::black_box([n; 10]),
    }
}
pub async fn fetch_block(bytes: Vec<u8>, h: Handle, n: u64, extra: Extra17) -> Result<Block, E32> {
    let r = make_leaf(&bytes, &h, n, extra).await;
    std::hint::black_box(&bytes);
    r
}
pub async fn get_block_at(
    store: &Store,
    tag: BlockTag,
    latest: u64,
    extra: Extra17,
) -> Result<Option<Block>, StoreErr> {
    let n = match tag {
        BlockTag::Latest | BlockTag::Finalized | BlockTag::Safe => latest,
        BlockTag::Earliest => 0,
        BlockTag::Pending => return Ok(None),
        BlockTag::Number(n) => n,
    };
    fetch_block(
        store.bytes.clone(),
        Handle {
            db: store.handle.db.clone(),
            flag: store.handle.flag,
        },
        n,
        extra,
    )
    .await
    .map(Some)
    .map_err(StoreErr::E39)
}
pub async fn caller_a(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 1, Extra17::default()).await {
        Ok(Some(_)) => 1,
        Ok(None) => 2,
        Err(_) => 3,
    }
}
pub async fn caller_b(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 2, Extra17(true, [3; 16])).await {
        Ok(Some(Block {
            header:
                ABlock {
                    header: AHeader { opt: None, .. },
                    ..
                },
            ..
        })) => 1,
        Ok(_) => 2,
        Err(_) => 4,
    }
}
pub async fn caller_c(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 3, Extra17::default()).await {
        Ok(Some(Block {
            header:
                ABlock {
                    header: AHeader { opt: Some(_), .. },
                    ..
                },
            ..
        })) => 9,
        Ok(_) => 2,
        Err(_) => 5,
    }
}

// The poll receives a block selector and saves the full-transaction flag across
// the await. Destructuring releases the auxiliary vectors before projection.

pub async fn block_view(
    store: &Store,
    arg: bool,
    tag: BlockTag,
    latest: u64,
    extra: Extra17,
) -> Result<Option<RpcView>, RpcErr> {
    let Some(Block { header, .. }) = get_block_at(store, tag, latest, extra).await? else {
        return Ok(None);
    };
    project(header, arg).map(Some)
}
pub async fn caller_view1(store: &Store, tag: BlockTag) -> usize {
    match block_view(store, true, tag, 7, Extra17::default()).await {
        Ok(Some(_)) => 1,
        Ok(None) => 2,
        Err(_) => 3,
    }
}
pub async fn caller_view2(store: &Store, tag: BlockTag) -> usize {
    match block_view(store, false, tag, 8, Extra17(true, [1; 16])).await {
        Ok(Some(x)) => x.body[3] as usize,
        Ok(None) => 5,
        Err(e) => e.code as usize,
    }
}
pub async fn other_fetch(store: &Store) -> usize {
    match fetch_block(
        store.bytes.clone(),
        store.handle.clone(),
        4,
        Extra17::default(),
    )
    .await
    {
        Ok(_) => 1,
        Err(_) => 7,
    }
}
pub async fn caller_index1(store: &Store, tag: BlockTag) -> usize {
    match transaction_at(store, 9, tag, 7, Extra17::default()).await {
        Ok(Some(_)) => 1,
        Ok(None) => 2,
        Err(_) => 3,
    }
}
pub async fn caller_index2(store: &Store, tag: BlockTag) -> usize {
    match transaction_at(store, 1, tag, 8, Extra17(true, [1; 16])).await {
        Ok(Some(x)) => x.body[3] as usize,
        Ok(None) => 5,
        Err(e) => e.code as usize,
    }
}
#[inline(never)]
fn drive(f: Pin<&mut dyn Future<Output = usize>>) -> usize {
    let mut f = std::hint::black_box(f);
    let mut cx = Context::from_waker(std::hint::black_box(Waker::noop()));
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => 0,
    }
}

// The index survives suspension. The converter returns the entire optional result.
pub async fn transaction_at(
    store: &Store,
    arg: u64,
    tag: BlockTag,
    latest: u64,
    extra: Extra17,
) -> Result<Option<TransactionAt>, RpcErr> {
    let Some(Block { header, .. }) = get_block_at(store, tag, latest, extra).await? else {
        return Ok(None);
    };
    transaction(header, arg)
}
#[inline(never)]
pub fn sink_tx_a(t: Tx) {
    std::hint::black_box(&t);
}
#[inline(never)]
pub fn sink_tx_b(t: Option<Tx>, u: Vec<Tx>) {
    std::hint::black_box((&t, &u));
}
#[inline(never)]
pub fn sink_tx_c(t: Box<Tx>) {
    std::hint::black_box(&t);
}
#[inline(never)]
pub fn sink_iter_a(m: std::collections::BTreeMap<u64, Node>) {
    let it = m.into_iter();
    std::hint::black_box(&it);
}
#[inline(never)]
pub fn sink_iter_b(m: std::collections::btree_map::IntoIter<u64, Node>) {
    std::hint::black_box(&m);
}
#[inline(never)]
pub fn sink_t38_a(v: Vec<T38>) {
    std::hint::black_box(&v);
}
#[inline(never)]
pub fn sink_t38_b(v: Box<[T38]>) {
    std::hint::black_box(&v);
}
const _: () = assert!(
    std::mem::size_of::<T120>() == 0x120
        && std::mem::size_of::<T38>() == 0x38
        && std::mem::size_of::<T28>() == 0x28
);
fn main() {
    let store = Store {
        pad: [0; 10],
        bytes: vec![1, 2, 3],
        handle: Handle {
            db: Arc::new(Db { x: 1 }),
            flag: 1,
        },
    };
    let tag = std::hint::black_box(BlockTag::Number(5));
    let r = drive(std::pin::pin!(caller_a(&store, tag)))
        + drive(std::pin::pin!(caller_b(&store, tag)))
        + drive(std::pin::pin!(caller_c(&store, tag)))
        + drive(std::pin::pin!(other_fetch(&store)))
        + drive(std::pin::pin!(caller_view1(&store, tag)))
        + drive(std::pin::pin!(caller_view2(&store, tag)))
        + drive(std::pin::pin!(caller_index1(&store, tag)))
        + drive(std::pin::pin!(caller_index2(&store, tag)));
    std::hint::black_box(r);
    if std::hint::black_box(r == 99) {
        let mk = || Tx::Legacy {
            input: bytes::Bytes::new(),
            a: bytes::Bytes::new(),
            b: bytes::Bytes::new(),
            pad: [0; 15],
        };
        sink_tx_a(mk());
        sink_tx_b(Some(mk()), vec![mk()]);
        sink_tx_c(Box::new(mk()));
        sink_iter_a(Default::default());
        sink_iter_b(std::collections::BTreeMap::new().into_iter());
        sink_t38_a(Vec::new());
        sink_t38_b(Vec::new().into_boxed_slice());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn block_and_output_layouts() {
        assert_eq!(size_of::<ABlock>(), 0x378);
        assert_eq!(offset_of!(Block, txs), 0x378);
        assert_eq!(offset_of!(Block, rc), 0x390);
        assert_eq!(offset_of!(Block, tail), 0x3a8);
        assert_eq!(size_of::<Option<Block>>(), 0x3e0);
        assert_eq!(size_of::<Poll<Result<Option<RpcView>, RpcErr>>>(), 0x3c0);
        assert_eq!(size_of::<Poll<Result<Option<TransactionAt>, RpcErr>>>(), 0x230);
    }

    #[test]
    fn pending_selector_short_circuits_both_converters() {
        let store = Store {
            pad: [0; 10],
            bytes: vec![],
            handle: Handle { db: Arc::new(Db { x: 1 }), flag: 1 },
        };
        let mut cx = Context::from_waker(Waker::noop());
        let index = transaction_at(&store, 0, BlockTag::Pending, 1, Extra17::default());
        let view = block_view(&store, true, BlockTag::Pending, 1, Extra17::default());
        assert!(matches!(std::pin::pin!(index).poll(&mut cx), Poll::Ready(Ok(None))));
        assert!(matches!(std::pin::pin!(view).poll(&mut cx), Poll::Ready(Ok(None))));
    }
}
