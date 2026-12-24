#![allow(dead_code)]
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use alloy_primitives::U256;
use alloy_eips::BlockId;
use alloy_rpc_types_eth::{TransactionRequest, BlockOverrides, state::StateOverride};
use alloy_primitives::Bytes;
use jsonrpsee_types::ErrorObjectOwned;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod lu;

pub enum Api {
    V0([u128; 5]), V1(u8), V2, V3, V4(std::cell::Cell<u8>), V5, V6, V7, V8, V9, V10,
    V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21(String), V22, V23, V24,
    V25, V26, V27(String), V28, V29(String), V30(String), V31(u64, String), V32,
    V33, V34, V35, V36(Box<dyn Send>),
}
pub enum Nested { First(u64), Second(u64, u64, u64) }
pub enum Detail { Nested(Nested), Opaque(anyhow::Error), Text(String), Other(String) }
pub enum Error { Api(Api), MissingRequestIp, RateLimited, Detail(Detail) }
impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self { Error::Detail(Detail::Opaque(e)) }
}
impl From<Error> for ErrorObjectOwned {
    #[inline(never)]
    fn from(e: Error) -> Self { black_box(&e); std::process::abort() }
}
impl From<Api> for ErrorObjectOwned {
    #[inline(never)]
    fn from(e: Api) -> Self { black_box(&e); std::process::abort() }
}

pub mod expensive_call_limiter {
use super::*;
#[repr(C)]
pub struct Limiter {
    pools: [Arc<Semaphore>; 2],
    timeouts: [f64; 2],
    pad: [u64; 14],
    id: Mutex<()>,
}
struct Site(&'static str, u32);

#[track_caller]
#[inline(never)]
#[unsafe(no_mangle)]
fn scoped(id: &Mutex<()>, (l, alt, site): (&Limiter, &bool, &Site), other: bool)
    -> (Arc<Semaphore>, f64)
{
    black_box((std::panic::Location::caller(), other, site));
    let _guard = id.lock().unwrap();
    let i = usize::from(*alt);
    (l.pools[i].clone(), l.timeouts[i])
}

pub async fn acquire(l: &Limiter, alt: bool) -> Result<(OwnedSemaphorePermit, f64), Error> {
    let (pool,t)={let site=Site(file!(),line!());scoped(&l.id, (l, &alt, &site), false)};
    let permit = lu::timeout(pool.acquire_owned(), t, "evm_rpc_expensive_call_permit")
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(Error::RateLimited)?;
    Ok((permit, t))
}
}

pub mod evm_rpc {
use super::*;
pub struct State([u64; 8]);

#[repr(C)]
pub struct EvmRpc {
    pad0: [u8; 0x78],
    limiter: Limiter,
    pad1: [u8; 0x3d8 - 0x78 - size_of::<Limiter>()],
    state: Arc<State>,
}

pub async fn blocking<T: Send + 'static>(
    name: &'static str,
    f: impl FnOnce() -> T + Send + 'static,
) -> anyhow::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| anyhow::anyhow!("{name} task failed: {e}"))
}

impl EvmRpc {
    #[cfg(not(feature = "question_tail"))]
    async fn run_expensive<T, F>(&self, name: &'static str, job: F) -> Result<T, Error>
    where
        T: Send + 'static,
        F: FnOnce(Arc<State>, &'static str, (OwnedSemaphorePermit, f64)) -> T + Send + 'static,
    {
        let permit = acquire(&self.limiter, false).await?;
        let state = self.state.clone();
        let out = blocking(name, move || job(state, name, permit)).await;
        out.map_err(Into::into)
    }
    #[cfg(feature = "question_tail")]
    async fn run_expensive<T, F>(&self, name: &'static str, job: F) -> Result<T, Error>
    where
        T: Send + 'static,
        F: FnOnce(Arc<State>, &'static str, (OwnedSemaphorePermit, f64)) -> T + Send + 'static,
    {
        let permit = acquire(&self.limiter, false).await?;
        let state = self.state.clone();
        let out = blocking(name, move || job(state, name, permit)).await?;
        Ok(out)
    }
}

#[async_trait::async_trait]
pub trait EthServer {
    async fn call(&self, request: TransactionRequest, block_id: Option<BlockId>, state_overrides: Option<StateOverride>, block_overrides: Option<Box<BlockOverrides>>) -> Result<Bytes, ErrorObjectOwned>;
    async fn estimate_gas(&self, request: TransactionRequest, block_id: Option<BlockId>, state_override: Option<StateOverride>) -> Result<U256, ErrorObjectOwned>;
}

#[async_trait::async_trait]
impl EthServer for EvmRpc {
    async fn call(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<Box<BlockOverrides>>,
    ) -> Result<Bytes, ErrorObjectOwned> {
        #[cfg(not(feature = "no_early_exit"))]
        if let Some(r) = None::<Result<Bytes, ErrorObjectOwned>> { return r; }
        Ok(self
            .run_expensive("eth_call", move |state, name, permit| call_job(state, (request, block_id, state_overrides, block_overrides), name, permit))
            .await??)
    }

    async fn estimate_gas(
        &self,
        request: TransactionRequest,
        _block_id: Option<BlockId>,
        state_override: Option<StateOverride>,
    ) -> Result<U256, ErrorObjectOwned> {
        #[cfg(not(feature = "no_early_exit"))]
        if let Some(r) = None::<Result<U256, ErrorObjectOwned>> { return r; }
        let args = (request, state_override);
        Ok(self
            .run_expensive("eth_estimateGas", move |state, name, permit| estimate_job(state, args, name, permit))
            .await??)
    }
}

#[inline(never)]
fn call_job(
    state: Arc<State>,
    args: (TransactionRequest, Option<BlockId>, Option<StateOverride>, Option<Box<BlockOverrides>>),
    name: &'static str,
    permit: (OwnedSemaphorePermit, f64),
) -> Result<Bytes, Api> {
    black_box((&state, &args.0, &args.1, &args.3, name, &permit));
    apply_overrides(args.2);
    Err(Api::V2)
}

#[inline(never)]
fn estimate_job(
    state: Arc<State>,
    args: (TransactionRequest, Option<StateOverride>),
    name: &'static str,
    permit: (OwnedSemaphorePermit, f64),
) -> Result<U256, Api> {
    black_box((&state, &args, name, &permit));
    Err(Api::V2)
}
}
use expensive_call_limiter::*;
use evm_rpc::*;

fn apply_overrides(o: Option<StateOverride>) {
    if let Some(o) = o {
        for (address, account) in o {
            black_box((address, account));
        }
    }
}

pub type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[inline(never)]
pub fn start<'a>(
    s: &'a EvmRpc,
    r: TransactionRequest,
    b: Option<BlockId>,
    o: Option<StateOverride>,
) -> Boxed<'a, Result<U256, ErrorObjectOwned>> {
    EthServer::estimate_gas(s, r, b, o)
}

#[inline(never)]
pub fn start_call<'a>(
    s: &'a EvmRpc,
    r: TransactionRequest,
    b: Option<BlockId>,
    o: Option<StateOverride>,
    bo: Option<Box<BlockOverrides>>,
) -> Boxed<'a, Result<Bytes, ErrorObjectOwned>> {
    EthServer::call(s, r, b, o, bo)
}

#[inline(never)]
fn drive(l:&Limiter,b:bool,cx:&mut std::task::Context<'_>)->bool {
    std::pin::pin!(acquire(l,b)).poll(cx).is_pending()
}
#[inline(never)]
fn second(l:&Limiter,b:bool,cx:&mut std::task::Context<'_>)->bool {
    std::pin::pin!(acquire(l,b)).poll(cx).is_ready()
}
#[inline(never)]
pub fn parse_override(s: &str) -> Option<StateOverride> {
    serde_json::from_str::<Option<StateOverride>>(s).ok().flatten()
}
fn main() {
    black_box((start as *const (), parse_override as *const ()));
    #[cfg(not(feature = "one_acquire_user"))]
    black_box((start_call as *const (), drive as *const (), second as *const ()));
}
