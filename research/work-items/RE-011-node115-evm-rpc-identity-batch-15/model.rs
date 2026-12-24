#![forbid(unsafe_code)]
#![allow(dead_code, unreachable_code)]
use base::*;
use std::{future::Future, hint::black_box, pin::Pin, sync::{Arc, Mutex}};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
mod lu;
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
pub async fn acquire(l: &Limiter, alt: bool) -> Result<(OwnedSemaphorePermit, f64), Error> {
    let (pool, t) = { let site = Site(file!(), line!()); scoped(&l.id, (l, &alt, &site), false) };
    let permit = lu::timeout(pool.acquire_owned(), t, "evm_rpc_expensive_call_permit")
        .await.ok().and_then(Result::ok).ok_or(Error::RateLimited)?;
    Ok((permit, t))
}
pub struct State([u64; 8]);
#[repr(C)]
pub struct EvmRpc { pad0: [u8; 0x78], limiter: Limiter, pad1: [u8; 0x3d8 - 0x78 - size_of::<Limiter>()], state: Arc<State> }
type Permit = (OwnedSemaphorePermit, f64);
type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
impl EvmRpc {
    async fn run_expensive<T, F>(&self, job: F, name: &'static str) -> Result<T, Error>
    where T: Send + 'static, F: FnOnce(Arc<State>, &'static str, Permit) -> T + Send + 'static {
        let permit = acquire(&self.limiter, false).await?;
        let state = self.state.clone();
        let out = lu::blocking(move || job(state, name, permit), name).await;
        out.map_err(Error::from)
    }
    fn estimate_gas<'a>(&'a self, request: Request, block_id: Option<BlockId>, overrides: Option<Overrides>) -> Boxed<'a, Result<[u64; 4], Reply>> {
        Box::pin(async move {
            if let Some(ret) = early::<Result<[u64; 4], Reply>>() { return ret; }
            let __self = self;
            let request = request;
            let _block_id = block_id;
            let overrides = overrides;
            let ret: Result<[u64; 4], Reply> = {
                if let Some(r) = early::<Result<[u64; 4], Reply>>() { return r; }
                Ok(__self.run_expensive(move |state, name, permit| estimate_job(state, (request, overrides), name, permit), "eth_estimateGas").await??)
            };
            ret
        })
    }
    fn call<'a>(&'a self, request: Request, block_id: Option<BlockId>, overrides: Option<Overrides>, block: Option<Box<[u64; 30]>>) -> Boxed<'a, Result<[u64; 3], Reply>> {
        Box::pin(async move {
            if let Some(ret) = early::<Result<[u64; 3], Reply>>() { return ret; }
            let __self = self;
            let request = request;
            let block_id = block_id;
            let overrides = overrides;
            let block = block;
            let ret: Result<[u64; 3], Reply> = {
                if let Some(r) = early::<Result<[u64; 3], Reply>>() { return r; }
                Ok(__self.run_expensive(move |state, name, permit| call_job(state, (request, block_id, overrides, block), name, permit), "eth_call").await??)
            };
            ret
        })
    }
}
#[inline(never)]
fn estimate_job(state: Arc<State>, args: (Request, Option<Overrides>), name: &'static str, permit: Permit) -> Result<[u64; 4], Api> {
    black_box((&state, &args, name, &permit)); opaque!(); Err(Api::V2)
}
#[inline(never)]
fn call_job(state: Arc<State>, args: (Request, Option<BlockId>, Option<Overrides>, Option<Box<[u64; 30]>>), name: &'static str, permit: Permit) -> Result<[u64; 3], Api> {
    black_box((&state, &args, name, &permit)); opaque!(); Err(Api::V2)
}
#[inline(never)]
fn drive(l: &Limiter, b: bool, cx: &mut std::task::Context<'_>) -> bool { std::pin::pin!(acquire(l, b)).poll(cx).is_pending() }
#[inline(never)]
pub fn entry() {
    black_box((EvmRpc::estimate_gas as fn(&'static EvmRpc, _, _, _) -> _, EvmRpc::call as fn(&'static EvmRpc, _, _, _, _) -> _, drive as *const ()));
    black_box((std::ptr::drop_in_place::<Account> as unsafe fn(_), std::ptr::drop_in_place::<Request> as unsafe fn(_)));
    black_box(<tokio::task::JoinHandle<Result<[u64; 4], Api>> as Future>::poll as fn(_, _) -> _);
}

