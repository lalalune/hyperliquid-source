//! The `eth_getBlockReceipts` handler of node #115 and the store future it awaits.
#![allow(dead_code)]
use base::*;
use std::{future::Future, hint::black_box, pin::Pin, task::{Context, Poll}};

// ---- Awaited block lookup (0x2a0bf50). Its own packet is RE-011-i3922-store-block-at. ----
pub struct Leaf([u64; 10]);
impl Drop for Leaf {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) { panic!() }
        black_box(&mut self.0);
    }
}
impl Future for Leaf {
    type Output = Result<Block, E32>;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        black_box((self, cx));
        opaque!();
        black_box(Poll::Pending)
    }
}
#[inline(never)]
fn leaf(b: &[u8], h: &Handle, n: u64, e: Option<Ip>) -> Leaf {
    black_box((b, h, n, e));
    Leaf(black_box([n; 10]))
}
pub async fn fetch(bytes: Vec<u8>, h: Handle, n: u64, e: Option<Ip>) -> Result<Block, E32> {
    let r = leaf(&bytes, &h, n, e).await;
    black_box(&bytes);
    r
}
pub async fn block_at(store: &Store, tag: Tag, latest: u64, e: Option<Ip>) -> Result<Option<Block>, StoreErr> {
    let n = match tag {
        Tag::Latest | Tag::Finalized | Tag::Safe => latest,
        Tag::Earliest => 0,
        Tag::Pending => return Ok(None),
        Tag::Number(n) => n,
    };
    let r = fetch(store.bytes.clone(), Handle { db: store.handle.db.clone(), flag: store.handle.flag }, n, e).await;
    let mut f = None;
    f.replace(r);
    Ok(f.transpose()?)
}

// ---- Block id resolution and the receipts future. ----
/// Hash index lookup (0x2698b20).
#[track_caller]
fn number_of<T>(i: &Index<T>, h: &[u8; 32]) -> Option<u64> {
    black_box((i, h, std::panic::Location::caller()));
    opaque!();
    black_box(None)
}
/// No id means the latest block. An unknown hash and the pending tag have no number.
#[inline]
fn number_for(store: &Store, id: Option<BlockId>, latest: u64) -> Option<u64> {
    match id {
        None => Some(latest),
        Some(BlockId::Hash(ByHash { hash, .. })) => match number_of(&store.index, &hash) {
            Some(n) => Some(n),
            None => None,
        },
        Some(BlockId::Number(t)) => match t {
            Tag::Latest | Tag::Finalized | Tag::Safe => Some(latest),
            Tag::Earliest => Some(0),
            Tag::Pending => None,
            Tag::Number(n) => Some(n),
        },
    }
}
pub async fn receipts(store: &Store, id: Option<BlockId>, latest: u64, e: Option<Ip>) -> Result<Option<Vec<Output>>, Reply> {
    let Some(n) = number_for(store, id, latest) else { return Ok(None) };
    let Some(Block { block, receipts, .. }) = block_at(store, Tag::Number(n), latest, e).await? else { return Ok(None) };
    let number = block.header.number;
    let base_fee = block.header.base_fee;
    let hash = block.hash();
    let excess = block.header.excess;
    let time = block.header.timestamp;
    let receipts = convert(receipts.into_iter());
    let r = block.into_body().transactions.into_iter().zip(receipts.iter()).enumerate()
        .map(|(i, (t, r))| output(t, r, i, &hash, &number, &base_fee, &excess, &time, &receipts))
        .collect::<Result<Vec<_>, _>>();
    r.map(Some)
}
#[inline]
fn convert(i: std::vec::IntoIter<Receipt>) -> Vec<Receipt> { i.map(|r| r).collect() }
/// Boundary for the per-transaction projection inside the collector (0x2784a20).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn output(t: Tx, r: &Receipt, i: usize, a: &[u8; 32], b: &u64, c: &Option<u64>, d: &Option<u64>, e: &u64, f: &Vec<Receipt>) -> Result<Output, Reply> {
    black_box((a, b, c, d, e, f, i, &t, r));
    opaque!();
    black_box(Err(Reply::C))
}

// ---- The handler. ----
pub struct Ext(Option<Box<[u64; 4]>>);
pub struct State([u64; 8]);
#[repr(C)]
pub struct EvmRpc { store: Store, pad: [u8; 0x3d8 - 0x78], state: Box<State> }
/// Per-request store and caller address (0x2a06530).
#[inline(never)]
fn context(s: &EvmRpc, m: Option<&[u64; 4]>) -> Result<(Store, Ip), StoreErr> {
    black_box((s, m));
    opaque!();
    black_box(Err(StoreErr::E37))
}
/// Latest block number (0x2a06710).
#[inline(never)]
fn latest(s: &State) -> u64 {
    black_box(s);
    opaque!();
    black_box(3)
}
type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
impl EvmRpc {
    fn block_receipts<'a>(&'a self, ext: &'a Ext, id: Option<BlockId>) -> Boxed<'a, Result<Option<Vec<Output>>, Reply>> {
        Box::pin(async move {
            if let Some(r) = early::<Result<Option<Vec<Output>>, Reply>>() { return r; }
            let __self = self;
            let id = id;
            let ext = ext;
            let r: Result<Option<Vec<Output>>, Reply> = {
                let (store, ip) = context(__self, ext.0.as_deref())?;
                receipts(&store, id, latest(&__self.state), Some(ip)).await
            };
            r
        })
    }
}
/// The exit `async_trait` emits before the body. It is never taken.
#[inline]
pub fn early<T>() -> Option<T> { None }

// ---- Second users, so that shared callees stay out of line. ----
type Pairs<'a> = std::iter::Enumerate<std::iter::Zip<std::vec::IntoIter<Tx>, std::slice::Iter<'a, Receipt>>>;
#[inline(never)]
fn again(it: Pairs<'_>, a: &[u8; 32], b: &u64, c: &Option<u64>, f: &Vec<Receipt>) -> Result<Vec<Output>, Reply> {
    black_box(it.map(move |(i, (t, r))| output(t, r, i, a, b, c, c, b, f)).collect())
}
#[inline(never)]
fn again2(it: std::vec::IntoIter<Receipt>) -> Vec<Receipt> { black_box(convert(it)) }
type Calls20 = std::collections::BTreeMap<[u8; 20], Inner>;
type Calls20Iter = std::collections::btree_map::IntoIter<[u8; 20], Inner>;
#[inline(never)]
fn sink_a(m: Calls20) { let it = m.into_iter(); black_box(&it); }
#[inline(never)]
fn sink_b(m: Calls20Iter) { black_box(&m); }
#[inline(never)]
fn sink_c(v: Vec<Calls>) { black_box(&v); }
#[inline(never)]
fn sink_d(v: Box<[Calls]>) { black_box(&v); }
#[inline(never)]
fn drive(s: &Store, t: Tag, e: Option<Ip>, cx: &mut Context<'_>) -> bool { std::pin::pin!(block_at(s, t, 1, e)).poll(cx).is_pending() }
#[inline(never)]
fn drive2(s: &Store, e: Option<Ip>, cx: &mut Context<'_>) -> bool { std::pin::pin!(fetch(vec![], s.handle.clone(), 1, e)).poll(cx).is_pending() }
#[inline(never)]
pub fn entry() {
    black_box((
        EvmRpc::block_receipts as fn(&'static EvmRpc, _, _) -> _,
        [drive as *const (), drive2 as *const (), again as *const (), again2 as *const (), sink_a as *const (),
         sink_b as *const (), sink_c as *const (), sink_d as *const (), number_of::<()> as *const ()],
    ));
    macro_rules! keep { ($($t:ty),* $(,)?) => { $(black_box(std::ptr::drop_in_place::<$t> as unsafe fn(_));)* } }
    keep!(Result<Vec<Output>, Reply>, Vec<Receipt>, Store, ABlock, Tail, Vec<AHeader>, [Calls], Calls20Iter);
}
