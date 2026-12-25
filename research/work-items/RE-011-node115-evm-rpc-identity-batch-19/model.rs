//! The `eth_feeHistory` handler of node #115, its calculation and the archive range it awaits.
#![allow(dead_code)]
use base::*;
use std::{future::Future, hint::black_box, pin::Pin, task::{Context, Poll}};

// ---- Awaited range read (0x2a0acc0). ----
pub struct Leaf<T = ()>([u64; 26], [T; 0]);
impl<T> Drop for Leaf<T> {
    fn drop(&mut self) { if black_box(false) { panic!() } opaque!(); black_box(&mut self.0); }
}
impl Future for Leaf {
    type Output = Result<Vec<Block>, E32>;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> { black_box((self, cx)); opaque!(); black_box(Poll::Pending) }
}
#[inline(never)]
fn leaf(b: &Vec<u8>, h: &Handle, lo: u64, hi: u64, e: Option<Ip>) -> Leaf { black_box((b, h, lo, hi, e)); Leaf(black_box([lo; 26]), []) }
pub async fn range(store: &Store, lo: u64, hi: u64, e: Option<Ip>) -> Result<Vec<Block>, StoreErr> {
    let Some(n) = hi.checked_sub(lo).and_then(|d| d.checked_add(1)) else { return Err(EthErr::InvalidBlockRange.into()) };
    let rows = leaf(&store.bytes, &store.handle, lo, hi, e).await.map_err(StoreErr::E39)?;
    opaque!();
    if rows.len() as u64 != n { return Err(EthErr::InvalidBlockRange.into()); }
    Ok(rows)
}

// ---- Rewards of one block (reth fee_history.rs). ----
pub struct GasReward { gas_used: u64, reward: u128 }
#[inline]
fn rewards(percentiles: &[f64], base_fee: u64, transactions: &[Tx], receipts: &[Receipt]) -> Result<Vec<u128>, EthErr> {
    let mut transactions = transactions.iter().zip(receipts).scan(0, |previous, (tx, receipt)| {
        let gas_used = receipt.1 - *previous;
        *previous = receipt.1;
        Some(GasReward { gas_used, reward: tx.tip(base_fee).unwrap_or_default() })
    }).collect::<Vec<_>>();
    let gas_used = receipts.last().map(|r| r.1).unwrap_or_default();
    transactions.sort_by_key(|tx| tx.reward);
    let mut tx_index = 0;
    let mut cumulative = transactions.first().map(|tx| tx.gas_used).unwrap_or_default();
    let mut out = Vec::with_capacity(percentiles.len());
    for percentile in percentiles {
        if transactions.is_empty() {
            out.push(0);
            continue;
        }
        let threshold = (gas_used as f64 * percentile / 100.) as u64;
        while cumulative < threshold && tx_index < transactions.len() - 1 {
            tx_index += 1;
            cumulative += transactions[tx_index].gas_used;
        }
        out.push(transactions[tx_index].reward);
    }
    Ok(out)
}
fn convert(i: std::slice::Iter<'_, Receipt>) -> Vec<Receipt> { i.cloned().map(|r| r).collect() }

#[inline] fn next_fee_of(c: Chain, h: &AHeader) -> Option<u64> { h.next_base_fee(spec(c).params_at(h.timestamp)) }
// ---- The calculation. ----
fn latest<T: Copy>(s: &EvmRpc, _t: T) -> Result<u64, LatestErr> { black_box(s); opaque!(); black_box(Ok(1)) }
#[inline]
fn height(s: &EvmRpc, t: Tag) -> Result<u64, LatestErr> { match t { Tag::Number(n) => Ok(n), _ => latest(s, ()) } }
pub async fn rows(s: &EvmRpc, ext: &Ext, lo: u64, hi: u64) -> Result<Vec<Block>, StoreErr> {
    if hi < lo { return Err(EthErr::InvalidBlockRange.into()); }
    let (store, ip) = context(s, ext.0.as_deref(), ())?;
    range(&store, lo, hi, Some(ip)).await
}
pub async fn history(s: &EvmRpc, ext: &Ext, mut count: u64, mut newest: Tag, percentiles: Option<Vec<f64>>) -> Result<Output, StoreErr> {
    if count == 0 {
        return Ok(Output::default());
    }
    if let Some(p) = &percentiles {
        if p.len() > 100 || p.windows(2).any(|w| w[0] > w[1] || w[0] > 100.) { return Err(EthErr::InvalidRewardPercentiles.into()); }
    }
    if count > 5 { count = 5; }
    if newest.is_pending() {
        newest = Tag::Latest;
        count = count.saturating_sub(1);
    }
    let end = match newest { Tag::Number(n) => n, _ => latest(s, ()).map(|n| n).map_err(|_| EthErr::HeaderNotFound(BlockId::Number(newest)))? };
    let end_plus = end.checked_add(1).ok_or(StoreErr::Eth(EthErr::InvalidBlockRange))?;
    if end_plus < count { count = end_plus; }
    let start = end_plus - count;
    let mut base_fees: Vec<u128> = Vec::new();
    let mut ratios: Vec<f64> = Vec::new();
    let mut blob_fees: Vec<u128> = Vec::new();
    let mut blob_ratios: Vec<f64> = Vec::new();
    let mut reward: Vec<Vec<u128>> = Vec::new();
    let blocks = rows(s, ext, start, end).await?;
    if blocks.len() as u64 != count { return Err(EthErr::InvalidBlockRange.into()); }
    for b in &blocks {
        let h = &b.block.header;
        base_fees.push(h.base_fee.unwrap_or_default() as u128);
        ratios.push(h.gas[1] as f64 / h.gas[0] as f64);
        blob_fees.push(h.blob_fee(BlobParams::cancun()).unwrap_or_default());
        blob_ratios.push(h.blob_gas_used.map(|g| g as f64 / 786432.).unwrap_or_default());
        if let Some(p) = &percentiles {
            let receipts = convert(b.receipts.iter());
            let d = Vec::new(); reward.push(rewards(p, h.base_fee.unwrap_or_default(), &b.block.body.transactions, &receipts).unwrap_or(d));
        }
    }
    let last = &blocks.last().expect("is present").block.header;
    base_fees.push(next_fee_of(s.chain, last).unwrap_or_default() as u128);
    blob_fees.push(last.next_blob_fee(BlobParams::cancun()).unwrap_or_default());
    Ok(Output { base_fee: base_fees, ratio: ratios, blob_fee: blob_fees, blob_ratio: blob_ratios, oldest: start, reward: percentiles.map(|_| reward) })
}

// ---- The handler. ----
pub struct Ext(Option<Box<[u64; 4]>>);
#[repr(C)]
pub struct EvmRpc { store: Store, pad: [u8; 0x3e8 - 0x78], chain: Chain }
/// Per-request store and caller address (0x2a06530).
fn context<T: Copy>(s: &EvmRpc, m: Option<&[u64; 4]>, _t: T) -> Result<(Store, Ip), StoreErr> { black_box((s, m)); opaque!(); black_box(Err(StoreErr::E37)) }
type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
impl EvmRpc {
    fn fee_history<'a>(&'a self, ext: &'a Ext, count: U64, newest: Tag, percentiles: Option<Vec<f64>>) -> Boxed<'a, Result<Output, Reply>> {
        Box::pin(async move {
            if let Some(__ret) = None::<Result<Output, Reply>> { #[allow(unreachable_code)] return __ret; }
            let __self = self;
            let count = count;
            let newest = newest;
            let percentiles = percentiles;
            let ext = ext;
            let r: Result<Output, Reply> = { Ok(history(__self, ext, count.to::<u64>(), newest, percentiles).await?) };
            r
        })
    }
}
/// The exit `async_trait` emits before the body. It is never taken.
#[inline]
pub fn early<T>() -> Option<T> { None }

// ---- Second users, so that shared callees stay out of line. ----
#[inline(never)]
fn drive(s: &Store, e: Option<Ip>, cx: &mut Context<'_>) -> bool { std::pin::pin!(range(s, 1, 2, e)).poll(cx).is_pending() }
#[inline(never)]
fn collect2(b: &Block, f: u64) -> Vec<GasReward> { let mut n = 0; b.block.body.transactions.iter().zip(&b.receipts).map(|(t, r)| { let g = r.1 - n; n = r.1; GasReward { gas_used: g, reward: t.tip(f).unwrap_or_default() } }).collect() }
#[inline(never)]
pub fn entry() {
    black_box((
        EvmRpc::fee_history as fn(&'static EvmRpc, _, _, _, _) -> _,
        [drive as *const (), collect2 as *const (), convert as *const (), latest::<()> as *const (), context::<()> as *const (), exponential::<()> as *const (), Forks::get::<()> as *const ()],
    ));
    macro_rules! keep { ($($t:ty),* $(,)?) => { $(black_box(std::ptr::drop_in_place::<$t> as unsafe fn(_));)* } }
    keep!(Leaf, Leaf, Block, Receipt, Store, EthErr, Leaf, Vec<Vec<u128>>, Vec<Receipt>, Vec<Block>);
}
