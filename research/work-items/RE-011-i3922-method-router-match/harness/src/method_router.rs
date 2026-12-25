//! The evm-rpc method router constructor of node 115, 0x2e375a0. MIT.
use crate::evm_rpc::{Chain, Config, Eth, EthApiServer, Store};
use crate::identity::{Net, NetApiServer, Web3, Web3ApiServer};
use axum::{
    body::{Body, Bytes},
    http::HeaderMap,
    routing::{post, MethodRouter},
};
use jsonrpsee::Methods;
use limits::{start, Limits, Lock};
use std::{
    hint::black_box,
    sync::{atomic::AtomicBool, Arc},
};

/// Puts the constructor in the codegen unit of `Methods`, next to `merge`.
pub trait Router {
    /// A second route, so that the endpoint setter has two callers as in the node.
    fn second() -> MethodRouter<(), Body> {
        post(|| async { "ok" })
    }
    fn router(
        chain: Chain,
        store: Arc<Store>,
        extra: Option<Methods>,
        config: Config,
    ) -> MethodRouter<(), Body> {
        assemble(chain, store, extra, config, Limits::new())
    }
}
impl Router for Methods {}

#[inline]
fn assemble(
    chain: Chain,
    store: Arc<Store>,
    extra: Option<Methods>,
    config: Config,
    limits: Limits,
) -> MethodRouter<(), Body> {
    let calls = Arc::new(Lock::new(()));
    let api = Eth {
        store,
        config,
        calls: calls.clone(),
        limits,
        chain,
    };
    let mut methods: Methods = api.into_rpc().into();
    methods.merge(Net(chain).into_rpc()).unwrap();
    methods.merge(Web3(chain).into_rpc()).unwrap();
    if let Some(extra) = extra {
        methods.merge(extra).unwrap();
    }
    let busy = Arc::new(AtomicBool::new(false));
    start();
    post(move |headers: HeaderMap, body: Bytes| async move {
        black_box((&calls, &busy, &methods, &headers));
        body
    })
}

/// Keeps both routes reachable from the probe binary.
#[inline(never)]
pub fn entry() -> (
    fn(Chain, Arc<Store>, Option<Methods>, Config) -> MethodRouter<(), Body>,
    fn() -> MethodRouter<(), Body>,
) {
    (<Methods as Router>::router, <Methods as Router>::second)
}
