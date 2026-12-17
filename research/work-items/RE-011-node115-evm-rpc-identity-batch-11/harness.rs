#![forbid(unsafe_code)]
//! Offline clean-room model for node #115 evm_rpc.rs:94 (`eth_getBlockReceipts`
//! JSON-RPC request poll with inlined `ParamsSequence::next`,
//! `0x2d0d290..0x2d0dfca`, 3,386 B).
//! Only the poll function is compared; the inner handler future is opaque past
//! its frame size (0x200), field offsets, and unwinding drop glue.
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

#[derive(Clone, Copy)]
pub enum BlockId {
    Hash([u8; 32], Option<bool>),
    Number(u64),
}
impl Decode for BlockId {
    fn value() -> Self {
        black_box(BlockId::Number(0))
    }
}

#[derive(Clone)]
pub struct Receipt {
    pub price: Option<u128>,
    pub rest: [u64; 68],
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
impl Server {
    async fn block_receipts(
        &self,
        block_id: BlockId,
        ext: &Extensions,
    ) -> Result<Option<Vec<Receipt>>, ErrorObject> {
        let pad = [0u64; 55];
        let g = Pending(black_box(0));
        black_box((self, ext, block_id, &pad));
        core::future::pending::<()>().await;
        black_box((g.0, &pad));
        black_box(Ok(None))
    }
}

type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, ErrorObject>> + 'a>>;
type Register = fn(Params, Id, Arc<Server>, Extensions, usize) -> Served<MethodResponse>;

mod get_block_receipts {
    use super::*;
    struct ParamsObject {
        block_id: BlockId,
    }
    impl Decode for ParamsObject {
        fn value() -> Self {
            ParamsObject {
                block_id: BlockId::value(),
            }
        }
    }
    trait Api {
        fn block_receipts<'a>(
            &'a self,
            ext: &'a Extensions,
            block_id: BlockId,
        ) -> Call<'a, Option<Vec<Receipt>>>;
    }
    impl Api for Server {
        fn block_receipts<'a>(
            &'a self,
            ext: &'a Extensions,
            block_id: BlockId,
        ) -> Call<'a, Option<Vec<Receipt>>> {
            Box::pin(Server::block_receipts(self, block_id, ext))
        }
    }
    pub fn register(
        params: Params,
        id: Id,
        server: Arc<Server>,
        ext: Extensions,
        limit: usize,
    ) -> Served<MethodResponse> {
        serve(
            params,
            id,
            server,
            ext,
            limit,
            |params: Params, server: Arc<Server>, ext: Extensions| async move {
                let block_id = decode_arguments!(
                    params,
                    Payload,
                    log_fail_parse,
                    log_fail_parse_as_object,
                    block_id: BlockId
                );
                Reply::into_payload(Api::block_receipts(server.as_ref(), &ext, block_id).await)
            },
        )
    }
}

pub fn entry() {
    black_box(get_block_receipts::register as Register);
}
