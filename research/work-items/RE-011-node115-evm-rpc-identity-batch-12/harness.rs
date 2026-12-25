#![forbid(unsafe_code)]
//! Offline clean-room model for node #115 evm_rpc.rs:94 (`eth_getLogs`
//! JSON-RPC request poll with inlined `ParamsSequence::next`,
//! `0x2d06f90..0x2d07e0a`, 3,706 B).
//! Only the poll function is compared. The handler future is opaque past its
//! size (0x798), argument offsets (filter +0, self +0x190, ext +0x198, state
//! +0x790) and unwinding drop glue. `Filter` is opaque past its size (0x190),
//! its byte-0 two-variant tag (niche 2 = Err, 3 = None) and out-of-line drop.
#![allow(dead_code, unused_parens)]
mod request_poll;
use request_poll::{serve, Reply, Response, Served};
use rpc::*;
use std::{future::Future, hint::black_box, pin::Pin, sync::Arc};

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

/// `BlockNumberOrTag`-shaped selector: five unit variants and a number.
pub enum BlockNumberOrTag { Latest, Finalized, Safe, Earliest, Pending, Number(u64) }
/// Block selector of a log filter: a two-variant enum whose tag is byte 0 and
/// carries the largest niche of `Filter`.
pub enum FilterBlockOption {
    Range { from_block: Option<BlockNumberOrTag>, to_block: Option<BlockNumberOrTag> },
    AtBlockHash([u8; 32]),
}
/// Eight-byte hasher state, as in a seeded fast hasher.
#[derive(Default, Clone, Copy)]
pub struct Seed(u64);
impl std::hash::BuildHasher for Seed {
    type Hasher = std::collections::hash_map::DefaultHasher;
    fn build_hasher(&self) -> Self::Hasher { Default::default() }
}
/// A set with a lazily built bloom list: 40 + 32 bytes, no usable niche.
pub struct FilterSet<T> {
    pub set: std::collections::HashSet<T, Seed>,
    pub bloom_filter: std::sync::OnceLock<Vec<[u8; 256]>>,
}
impl<T> FilterSet<T> {
    fn empty() -> Self {
        FilterSet { set: std::collections::HashSet::with_hasher(Seed(black_box(0))), bloom_filter: std::sync::OnceLock::new() }
    }
}
pub struct Filter {
    pub block_option: FilterBlockOption,
    pub address: FilterSet<[u8; 20]>,
    pub topics: [FilterSet<[u8; 32]>; 4],
}
const _: () = assert!(std::mem::size_of::<Filter>() == 0x190);
impl Decode for Filter {
    fn value() -> Self {
        black_box(Filter {
            block_option: FilterBlockOption::Range { from_block: None, to_block: None },
            address: FilterSet::empty(),
            topics: [FilterSet::empty(), FilterSet::empty(), FilterSet::empty(), FilterSet::empty()],
        })
    }
}

#[derive(Clone)]
pub struct Log {
    pub a: Vec<u64>,
}

pub struct Pending(u64);
impl Drop for Pending {
    fn drop(&mut self) {
        if black_box(self.0) == 1 {
            panic!("release");
        }
        black_box(&mut self.0);
    }
}

pub struct Server(u64, support::Server);

type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, ErrorObject>> + 'a>>;
type Register = fn(Params, Id, Arc<Server>, Extensions, usize) -> Served<MethodResponse>;

mod get_logs {
    use super::*;
    trait Api {
        fn logs<'a>(&'a self, ext: &'a Extensions, filter: Filter) -> Call<'a, Vec<Log>>;
    }
    // The impl is written as `#[async_trait]` (0.1) expands an `async fn`:
    // the arguments are rebound inside one boxed `async move` block.
    impl Api for Server {
        fn logs<'a>(&'a self, ext: &'a Extensions, filter: Filter) -> Call<'a, Vec<Log>> {
            Box::pin(async move {
                if let Some(__ret) = None::<Result<Vec<Log>, ErrorObject>> {
                    #[allow(unreachable_code)]
                    return __ret;
                }
                let __self = self;
                let filter = filter;
                let __ret: Result<Vec<Log>, ErrorObject> = {
                    let pad = [0u64; 139];
                    let g = Pending(black_box(0));
                    black_box((__self, ext, &filter, &pad));
                    core::future::pending::<()>().await;
                    black_box((g.0, &pad));
                    drop(filter);
                    black_box(Ok(Vec::new()))
                };
                #[allow(unreachable_code)]
                __ret
            })
        }
    }
    pub fn register(params: Params, id: Id, server: Arc<Server>, ext: Extensions, limit: usize) -> Served<MethodResponse> {
        serve(params, id, server, ext, limit, |params: Params, server: Arc<Server>, ext: Extensions| async move {
            let (filter) = if params.is_object() {
                struct ParamsObject<G0> {
                    filter: G0,
                }
                impl<G0: Decode> Decode for ParamsObject<G0> {
                    fn value() -> Self {
                        ParamsObject { filter: G0::value() }
                    }
                }
                let parsed: ParamsObject<Filter> = match params.parse() {
                    Ok(p) => p,
                    Err(e) => {
                        log_fail_parse_as_object(&e);
                        return Payload::error(e);
                    }
                };
                (parsed.filter)
            } else {
                let mut seq = params.sequence();
                let filter: Filter = match seq.next() {
                    Ok(v) => v,
                    Err(e) => {
                        log_fail_parse(stringify!(filter), stringify!(Filter), &e, false);
                        return Payload::error(e);
                    }
                };
                (filter)
            };
            Reply::into_payload(Api::logs(server.as_ref(), &ext, filter).await)
        })
    }
}

pub fn entry() {
    black_box(get_logs::register as Register);
}
