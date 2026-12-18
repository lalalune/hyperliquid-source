//! MIT. Reply adapters and method model adapted from identity batch 7.
#![forbid(unsafe_code)]
mod request_poll;
use request_poll::{serve, Reply, Response, Served};
use rpc::*;
use service::block_read::BlockSelector as BlockNumberOrTag;
use service::*;
use std::{hint::black_box, sync::Arc};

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

type Register = fn(Params, Id, Arc<Server>, Extensions, usize) -> Served<MethodResponse>;
macro_rules! pair {
    ($method:ident,$spawn:ident, $out:ty, $($arg:ident: $ty:ident),+) => {
        mod $method {
            use super::*;
            struct ParamsObject { $($arg: $ty),+ }
            impl Decode for ParamsObject {
                fn value() -> Self { ParamsObject { $($arg: <$ty>::value()),+ } }
            }
            trait Api { fn $method<'a>(&'a self, ext: &'a Extensions, $($arg: $ty),+) -> Call<'a, $out>; }
            impl Api for Server {
                fn $method<'a>(&'a self, ext: &'a Extensions, $($arg: $ty),+) -> Call<'a, $out> { self.$spawn(ext,$($arg),+) }
            }
            pub fn register(params: Params, id: Id, server: Arc<Server>, ext: Extensions, limit: usize) -> Served<MethodResponse> {
                serve(params, id, server, ext, limit, |params: Params, server: Arc<Server>, ext: Extensions| async move {
                    let ($($arg),+) = decode_arguments!(params, Payload, log_fail_parse, log_fail_parse_as_object, $($arg: $ty),+);
                    Reply::into_payload(Api::$method(server.as_ref(), &ext, $($arg),+).await)
                })
            }
        }
    };
}
pair!(tx_number,spawn_tn, Option<Transaction>, number: BlockNumberOrTag, index: Index);
pair!(tx_hash,spawn_th, Option<Transaction>, hash: B256, index: Index);
pair!(block_number,spawn_bn, Option<Full>, number: BlockNumberOrTag, full: bool);
pair!(block_hash,spawn_bh, Option<Full>, hash: B256, full: bool);
pub fn entry() {
    let funcs: [Register; 4] = [
        tx_number::register,
        tx_hash::register,
        block_number::register,
        block_hash::register,
    ];
    for f in funcs {
        black_box(f);
    }
}
