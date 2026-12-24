//! The `eth_getTransactionReceipt` handler of node #115 and the two store futures it awaits.
#![allow(dead_code)]
use base::*;
use std::{future::Future, hint::black_box, pin::Pin, task::{Context, Poll}};

// ---- Awaited block read (0x2a191e0). ----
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
fn leaf(b: &Vec<u8>, h: &Handle, n: u64, e: Option<Ip>) -> Leaf {
    black_box((b, h, n, e));
    Leaf(black_box([n; 10]))
}
pub async fn fetch(bytes: Vec<u8>, h: Handle, n: u64, e: Option<Ip>) -> Result<Block, E32> {
    let r = leaf(&bytes, &h, n, e).await;
    black_box(&bytes);
    r
}
/// Transaction index lookup (0x2698760): block number and position.
#[track_caller]
fn position<T>(i: &Store<T>, h: &[u8; 32]) -> Option<(u64, u64)> {
    black_box((i, &h, std::panic::Location::caller()));
    opaque!();
    black_box(None)
}
#[inline]
fn convert(i: std::vec::IntoIter<Receipt>) -> Vec<Receipt> { i.map(|r| r).collect() }
/// The transaction, its block context and receipt, and every receipt of the block.
pub async fn transaction(store: &Store, hash: [u8; 32], e: Option<Ip>) -> Result<Option<(Tx, Meta, Receipt, Vec<Receipt>)>, StoreErr> {
    let Some((number, index)) = position(store, &{ hash }) else { return Ok(None) };
    let Block { block, receipts, .. } = fetch(store.bytes.clone(), Handle { db: store.handle.db.clone(), flag: store.handle.flag }, number, e).await?;
    let block_hash = block.hash();
    let base_fee = block.header.base_fee;
    let excess = block.header.excess;
    let time = block.header.timestamp;
    let i = index as usize;
    let Some(tx) = block.into_body().transactions.into_iter().nth(i) else { return Ok(None) };
    let receipts = convert(receipts.into_iter());
    let Some(receipt) = receipts.get(i).cloned() else { return Ok(None) };
    let meta = Meta { tx_hash: *tx.hash(), index, block_hash, number, base_fee, excess, time };
    Ok(Some((tx, meta, receipt, receipts)))
}
/// Boundary for the reply assembler (GOT 0x64e2248).
#[inline(never)]
fn build(t: &Tx, m: Meta, r: Receipt, a: &[Receipt]) -> Result<Output, Reply> {
    black_box((t, &m, &r, a));
    opaque!();
    black_box(Err(Reply::C))
}
pub async fn receipt(store: &Store, hash: [u8; 32], e: Option<Ip>) -> Result<Option<Output>, Reply> {
    let Some((tx, meta, receipt, receipts)) = transaction(store, hash, e).await? else { return Ok(None) };
    let r = build(&tx, meta, receipt, &receipts)?;
    Ok(Some(r))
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
type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
impl EvmRpc {
    fn transaction_receipt<'a>(&'a self, ext: &'a Ext, hash: [u8; 32]) -> Boxed<'a, Result<Option<Output>, Reply>> {
        Box::pin(async move {
            if let Some(r) = early::<Result<Option<Output>, Reply>>() { return r; }
            let __self = self;
            let hash = hash;
            let ext = ext;
            let r: Result<Option<Output>, Reply> = {
                let (store, ip) = context(__self, ext.0.as_deref())?;
                receipt(&store, hash, Some(ip)).await
            };
            r
        })
    }
}
/// The exit `async_trait` emits before the body. It is never taken.
#[inline]
pub fn early<T>() -> Option<T> { None }

// ---- Second users, so that shared callees stay out of line. ----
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
fn drive2(s: &Store, e: Option<Ip>, cx: &mut Context<'_>) -> bool { std::pin::pin!(fetch(Default::default(), s.handle.clone(), 1, e)).poll(cx).is_pending() }
#[inline(never)]
pub fn entry() {
    black_box((
        EvmRpc::transaction_receipt as fn(&'static EvmRpc, _, _) -> _,
        [drive2 as *const (), again2 as *const (), sink_a as *const (),
         sink_b as *const (), sink_c as *const (), sink_d as *const (), position::<()> as *const (), Tx::<()>::hash as *const ()],
    ));
    macro_rules! keep { ($($t:ty),* $(,)?) => { $(black_box(std::ptr::drop_in_place::<$t> as unsafe fn(_));)* } }
    keep!(Tx, std::vec::IntoIter<Tx>, Vec<Receipt>, Store, ABlock, Tail, Vec<AHeader>, [Calls], Calls20Iter);
}
