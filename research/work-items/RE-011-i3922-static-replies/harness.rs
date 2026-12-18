#![forbid(unsafe_code)]
//! Two static replies installed by the core EVM RPC builder.
use rpc::*;
use std::hint::black_box;
use std::sync::Arc;

type Call = Arc<dyn Fn(Id, Params, usize, Extensions) -> MethodResponse>;

fn syncing(server: Arc<support::Server>) -> Call {
    Arc::new(move |id, params, limit, ext| {
        let _server = &server;
        drop(params);
        let payload = Payload::success(cfg!(changed_reply));
        MethodResponse::response(id, payload, limit).with_extensions(ext)
    })
}

fn priority(server: Arc<support::Server>) -> Call {
    Arc::new(move |id, params, limit, ext| {
        let _server = &server;
        drop(params);
        let payload = zero_priority();
        MethodResponse::response(id, payload, limit).with_extensions(ext)
    })
}

pub fn entry() {
    let server = black_box(Arc::new(support::Server(String::new())));
    black_box(syncing(server.clone()));
    black_box(priority(server));
}
