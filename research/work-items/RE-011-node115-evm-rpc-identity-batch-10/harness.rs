#![forbid(unsafe_code)]
//! Offline clean-room model for node #115 evm_write_forwarder.rs:15
//! (`eth_sendRawTransaction` JSON-RPC request poll, 0x16b3dd0..0x16b471d, 2,381 B).
//! Only the poll function is compared; the inner forwarder future is opaque past
//! its frame size (0x3c8), field offsets, and out-of-line drop glue.
#![allow(dead_code)]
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

#[derive(Clone)]
pub struct Bytes(pub bytes::Bytes);
impl Decode for Bytes {
    fn value() -> Self {
        black_box(Bytes(bytes::Bytes::new()))
    }
}

type B256 = [u8; 32];

pub struct Forwarder(u64, support::Server);
impl Forwarder {
    async fn send_raw_transaction(&self, bytes: Bytes) -> Result<B256, ErrorObject> {
        let pad = [0u64; 105];
        let v1 = Vec::<u8>::new();
        let v2 = Vec::<u8>::new();
        if black_box(false) {
            black_box(bytes);
        } else {
            black_box((self, &pad, &v1, &v2));
            core::future::pending::<()>().await;
            black_box((bytes, &v1, &v2));
        }
        black_box(Ok([0; 32]))
    }
}

type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, ErrorObject>> + 'a>>;
type Register = fn(Params, Id, Arc<Forwarder>, Extensions, usize) -> Served<MethodResponse>;

mod send_raw_tx {
    use super::*;
    struct ParamsObject {
        bytes: Bytes,
    }
    impl Decode for ParamsObject {
        fn value() -> Self {
            ParamsObject {
                bytes: Bytes::value(),
            }
        }
    }
    trait Api {
        fn send_raw_transaction<'a>(&'a self, bytes: Bytes) -> Call<'a, B256>;
    }
    impl Api for Forwarder {
        fn send_raw_transaction<'a>(&'a self, bytes: Bytes) -> Call<'a, B256> {
            Box::pin(Forwarder::send_raw_transaction(self, bytes))
        }
    }
    pub fn register(
        params: Params,
        id: Id,
        server: Arc<Forwarder>,
        ext: Extensions,
        limit: usize,
    ) -> Served<MethodResponse> {
        serve(
            params,
            id,
            server,
            ext,
            limit,
            |params: Params, server: Arc<Forwarder>, _ext: Extensions| async move {
                let bytes = decode_arguments!(
                    params,
                    Payload,
                    log_fail_parse,
                    log_fail_parse_as_object,
                    bytes: Bytes
                );
                let res = Api::send_raw_transaction(server.as_ref(), bytes).await;
                Reply::into_payload(res)
            },
        )
    }
}

pub fn entry() {
    black_box(send_raw_tx::register as Register);
}
