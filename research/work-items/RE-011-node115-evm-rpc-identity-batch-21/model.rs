//! The `eth_getLogs` handler of node #115, the log query it awaits, its permit and its archive range.
#![allow(dead_code, unreachable_code)]
use base::*;
use std::{future::Future, hint::black_box, pin::Pin, sync::{Arc, Mutex}, task::{Context, Poll}, time::Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
mod lu;

// ---- Permit (0x2a04070), as in batch 20. ----
#[repr(C)]
pub struct Limiter { pools: [Arc<Semaphore>; 2], timeouts: [f64; 2], pad: [u64; 14], id: Mutex<()> }
struct Site(&'static str, u32);
#[track_caller]
#[inline(never)]
fn scoped(id: &Mutex<()>, (l, alt, site): (&Limiter, &bool, &Site), other: bool) -> (Arc<Semaphore>, f64) {
    black_box((std::panic::Location::caller(), other, site));
    let _guard = id.lock().unwrap();
    let i = usize::from(*alt);
    (l.pools[i].clone(), l.timeouts[i])
}
pub async fn acquire(l: &Limiter, alt: bool) -> Result<(OwnedSemaphorePermit, f64), StoreErr> {
    let (pool, t) = { let site = Site(file!(), line!()); scoped(&l.id, (l, &alt, &site), false) };
    let permit = lu::timeout(pool.acquire_owned(), t, "evm_rpc_expensive_call_permit")
        .await.ok().and_then(Result::ok).ok_or(StoreErr::E38)?;
    Ok((permit, t))
}

// ---- Archive range (0x2a0acc0), as in batch 19. ----
pub struct Leaf<T = ()>([u64; 26], [T; 0]);
impl<T> Drop for Leaf<T> { fn drop(&mut self) { if black_box(false) { panic!() } opaque!(); black_box(&mut self.0); } }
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

// ---- The log query. ----
const MAX_SET: usize = 1000;
fn secs(t: Instant) -> f64 { let x = t.elapsed().as_secs_f64(); if x.is_finite() { x } else { 0. } }
pub async fn query(store: &Store, filter: Filter, head: u64, charges: &Arc<Charges>, ip: Ip, limiter: &Limiter) -> Result<Vec<RpcLog>, StoreErr> {
    if filter.address.len() > MAX_SET || filter.topics.iter().any(|t| t.len() > MAX_SET) {
        return Err(EthErr::Limit(format!("query exceeds max addresses or topics per position {}", MAX_SET)).into());
    }
    let (from, to) = match filter.bounds {
        Bounds::At(hash) => {
            let Some(n) = resolve(store, Some(hash.into()), head, ()) else { return Err(EthErr::HeaderNotFound(hash.into()).into()) };
            (n, n)
        }
        Bounds::Range { from, to } => {
            let Some(lo) = resolve(store, from.map(BlockId::Number), head, ()) else { return Err(EthErr::HeaderNotFound(from.unwrap_or_default().into()).into()) };
            let Some(hi) = resolve(store, to.map(BlockId::Number), head, ()) else { return Err(EthErr::HeaderNotFound(to.unwrap_or_default().into()).into()) };
            if hi < lo { return Err(EthErr::InvalidBlockRange.into()); }
            let n = hi - lo;
            if n > MAX_RANGE { return Err(EthErr::Limit(format!("query exceeds max block range {}", MAX_RANGE)).into()); }
            if let Some(n) = (n / 5).checked_sub(1).and_then(std::num::NonZeroU64::new) { let n = n.get(); if charges.over(&ip, &n, ()) { return Err(StoreErr::E38); } }
            (lo, hi)
        }
    };
    let permit = if to.saturating_sub(from) <= 4 { None } else { Some(acquire(limiter, true).await?) };
    let start = Instant::now();
    let mut logs = Vec::new();
    let mut budget = 1u64 << 20;
    let addresses = address_filter(&filter.address);
    let topics = topics_filter(&filter.topics);
    for lo in (from..=to).step_by(5) {
        if let Some((_, t)) = &permit { if secs(start) >= *t { return Err(EthErr::Timeout(seconds(*t)).into()); } }
        let hi = lo.saturating_add(4).min(to);
        let rows = range(store, lo, hi, Some(ip)).await?;
        for Block { block, receipts, .. } in rows {
            if matches_address(block.header.bloom, &addresses) && matches_topics(block.header.bloom, &topics) {
                collect(&mut logs, &mut budget, &filter, &block, &receipts, false)?;
            }
        }
    }
    Ok(logs)
}

// ---- The handler. ----
pub struct Ext(Option<Box<[u64; 4]>>);
#[repr(C)]
pub struct EvmRpc { store: Store, limiter: Limiter, pad: [u8; 0x3d8 - 0x78 - size_of::<Limiter>()], heads: &'static Head, charges: Arc<Charges> }
/// Per-request store and caller address (0x2a06530).
fn context<T: Copy>(s: &EvmRpc, m: Option<&[u64; 4]>, _t: T) -> Result<(Store, Ip), StoreErr> { black_box((s, m)); opaque!(); black_box(Err(StoreErr::E37)) }
type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
impl EvmRpc {
    fn get_logs<'a>(&'a self, ext: &'a Ext, filter: Filter) -> Boxed<'a, Result<Vec<RpcLog>, Reply>> {
        Box::pin(async move {
            if let Some(__ret) = None::<Result<Vec<RpcLog>, Reply>> { #[allow(unreachable_code)] return __ret; }
            let __self = self;
            let filter = filter;
            let ext = ext;
            let r: Result<Vec<RpcLog>, Reply> = {
                let (store, ip) = context(__self, ext.0.as_deref(), ())?;
                Ok(query(&store, filter, head(__self.heads, ()), &__self.charges, ip, &__self.limiter).await?)
            };
            r
        })
    }
}
#[inline(never)]
fn drive(l: &Limiter, s: &Store, b: bool, cx: &mut Context<'_>) -> bool { std::pin::pin!(acquire(l, b)).poll(cx).is_pending() || std::pin::pin!(range(s, 0, 1, None)).poll(cx).is_pending() }
#[inline(never)]
pub fn entry() {
    black_box((context::<()> as fn(_, _, _) -> _, resolve::<()> as fn(_, _, _, _) -> _, head::<()> as fn(_, _) -> _, Charges::over::<()> as fn(_, _, _, _) -> _));
    black_box((EvmRpc::get_logs as fn(&'static EvmRpc, _, _) -> _, drive as *const ()));
    black_box((std::ptr::drop_in_place::<Filter> as unsafe fn(_), std::ptr::drop_in_place::<Vec<Block>> as unsafe fn(_), std::ptr::drop_in_place::<Store> as unsafe fn(_), std::ptr::drop_in_place::<Receipt> as unsafe fn(_), std::ptr::drop_in_place::<Vec<RpcLog>> as unsafe fn(_)));
    black_box((into::<std::collections::btree_map::IntoIter<[u8; 20], Inner>> as fn(_), into2::<std::collections::btree_map::IntoIter<[u8; 20], Inner>> as fn(_)));
}
#[inline(never)] fn into<T>(t: T) { black_box(&t); }
#[inline(never)] fn into2<T>(t: Option<T>) { black_box(&t); }
