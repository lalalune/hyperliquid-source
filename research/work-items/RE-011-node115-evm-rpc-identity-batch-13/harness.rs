#![forbid(unsafe_code)]
//! Offline clean-room model for node #115 evm_rpc.rs:94 (`eth_estimateGas`
//! JSON-RPC request poll, `0x2d062f0..0x2d06f86`, 3,222 B).
//! Only the poll function is compared. The three argument decoders, the reply
//! encoder and the argument types are layout and ownership boundaries.
#![allow(dead_code, unused_parens)]
mod request_poll;
use request_poll::{serve, Reply, Response, Served};
use rpc::*;
use std::{future::Future, hint::black_box, pin::Pin, ptr::NonNull, sync::Arc};

impl<T: Clone + 'static> Reply for Result<T, ErrorObject> {
    type Id = Id;
    type Payload = Payload<T>;
    type Response = MethodResponse;
    fn into_payload(self) -> Payload<T> {
        match self {
            Ok(v) => Payload::success(v),
            Err(e) => Payload::error(e),
        }
    }
    fn encode(id: Id, p: Payload<T>, limit: usize) -> MethodResponse {
        MethodResponse::response(id, p, limit)
    }
}
impl<T: Clone + 'static> Reply for Payload<T> {
    type Id = Id;
    type Payload = Payload<T>;
    type Response = MethodResponse;
    fn into_payload(self) -> Payload<T> {
        self
    }
    fn encode(id: Id, p: Payload<T>, limit: usize) -> MethodResponse {
        MethodResponse::response(id, p, limit)
    }
}
impl Response for MethodResponse {
    type Extensions = Extensions;
    fn with_extensions(self, e: Extensions) -> Self {
        MethodResponse::with_extensions(self, e)
    }
}

macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}

/// 0x1e0 bytes, 16-aligned; the 16-byte option tag carries the niche.
/// The type parameter only keeps its drop local to this crate.
pub struct TransactionRequest<T = u128> {
    pub price: Option<T>,
    pub rest: [T; 28],
}
impl<T> Drop for TransactionRequest<T> {
    fn drop(&mut self) {
        opaque!();
        if black_box(false) { panic!() }
        black_box(self);
    }
}
/// 40 bytes, tag in byte 0; `None` is tag 2.
#[derive(Clone, Copy)]
pub enum BlockId { Hash([u8; 32], Option<bool>), Number(u64) }
/// 40-byte map; the control pointer comes first and is the niche.
pub struct Table<T = u8> { ctrl: NonNull<T>, words: [usize; 3] }
impl<T> Drop for Table<T> {
    fn drop(&mut self) {
        opaque!();
        if black_box(false) { panic!() }
        black_box(self);
    }
}
pub struct StateOverride { table: Table, seed: u64 }
const _: () = assert!(size_of::<TransactionRequest>() == 0x1e0 && size_of::<Option<BlockId>>() == 40 && size_of::<Option<StateOverride>>() == 40);
impl Decode for TransactionRequest {
    fn value() -> Self { black_box(TransactionRequest { price: None, rest: [0; 28] }) }
}
impl Decode for BlockId {
    fn value() -> Self { black_box(BlockId::Number(0)) }
}
impl Decode for StateOverride {
    fn value() -> Self { black_box(StateOverride { table: Table { ctrl: NonNull::dangling(), words: [0; 3] }, seed: 0 }) }
}

pub struct Pending(u64);
impl Drop for Pending {
    fn drop(&mut self) {
        if black_box(self.0) == 1 { panic!("release"); }
        black_box(&mut self.0);
    }
}
pub struct Server(u64, support::Server);

type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, ErrorObject>> + 'a>>;
type Register = fn(Params, Id, Arc<Server>, Extensions, usize) -> Served<MethodResponse>;
type U256 = [u64; 4];

mod estimate_gas {
    use super::*;
    trait Api {
        fn estimate_gas<'a>(&'a self, request: TransactionRequest, block_id: Option<BlockId>, state_override: Option<StateOverride>) -> Call<'a, U256>;
    }
    // Written as `#[async_trait]` (0.1) expands an `async fn`. `pad` is live
    // across both suspension points, so it sits in the coroutine prefix.
    impl Api for Server {
        fn estimate_gas<'a>(&'a self, request: TransactionRequest, block_id: Option<BlockId>, state_override: Option<StateOverride>) -> Call<'a, U256> {
            Box::pin(async move {
                if let Some(__ret) = None::<Result<U256, ErrorObject>> {
                    #[allow(unreachable_code)]
                    return __ret;
                }
                let __self = self;
                let request = request;
                let block_id = block_id;
                let state_override = state_override;
                let __ret: Result<U256, ErrorObject> = {
                    let pad = [0u64; 204];
                    black_box((__self, request, block_id, state_override, &pad));
                    core::future::pending::<()>().await;
                    black_box(&pad);
                    core::future::pending::<()>().await;
                    black_box(&pad);
                    black_box(Ok([0; 4]))
                };
                #[allow(unreachable_code)]
                __ret
            })
        }
    }
    struct ParamsObject<G0, G1, G2> { request: G0, block_id: G1, state_override: G2 }
    impl<G0: Decode, G1: Decode, G2: Decode> Decode for ParamsObject<G0, G1, G2> {
        fn value() -> Self {
            ParamsObject { request: G0::value(), block_id: G1::value(), state_override: G2::value() }
        }
    }
    macro_rules! positional {
        ($seq:ident $read:ident $arg:ident $ty:ty, $name:expr, $opt:literal) => {
            match $seq.$read() {
                Ok(v) => v,
                Err(e) => {
                    log_fail_parse(stringify!($arg), $name, &e, $opt);
                    return Payload::error(e);
                }
            }
        };
    }
    pub fn register(params: Params, id: Id, server: Arc<Server>, ext: Extensions, limit: usize) -> Served<MethodResponse> {
        serve(params, id, server, ext, limit, |params: Params, server: Arc<Server>, _: Extensions| async move {
            let (request, block_id, state_override) = if params.is_object() {
                let parsed: ParamsObject<TransactionRequest, Option<BlockId>, Option<StateOverride>> = match params.parse() {
                    Ok(p) => p,
                    Err(e) => {
                        log_fail_parse_as_object(&e);
                        return Payload::error(e);
                    }
                };
                (parsed.request, parsed.block_id, parsed.state_override)
            } else {
                let mut seq = params.sequence();
                let request: TransactionRequest = positional!(seq next_far request TransactionRequest, "TransactionRequest", false);
                let block_id: Option<BlockId> = positional!(seq optional_next block_id Option<BlockId>, "Option < BlockId >", true);
                let state_override: Option<StateOverride> = positional!(seq optional_next_far state_override Option<StateOverride>, "Option < StateOverride >", true);
                (request, block_id, state_override)
            };
            Reply::into_payload(Api::estimate_gas(server.as_ref(), request, block_id, state_override).await)
        })
    }
}

pub fn entry() {
    black_box(estimate_gas::register as Register);
}
