// MIT. RE-011 / #3922. Generic codec entry points for forwarding responses.
use alloy_primitives::B256;
use jsonrpsee_types::ErrorObject;
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    pub data: Option<Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum JsonRpcResult {
    Result { result: B256 },
    Error { error: JsonRpcError },
}

#[derive(Deserialize)]
pub struct JsonRpcResponse {
    #[serde(flatten)]
    pub result: JsonRpcResult,
}

fn main() {
    black_box(serde_json::from_str::<JsonRpcError> as fn(&'static str) -> _);
    black_box(
        std::ptr::drop_in_place::<Result<Box<RawValue>, serde_json::Error>> as unsafe fn(*mut _),
    );
    black_box(std::ptr::drop_in_place::<JsonRpcError> as unsafe fn(*mut _));
    black_box(std::ptr::drop_in_place::<Value> as unsafe fn(*mut _));
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut _));
    black_box(serde_json::from_str::<JsonRpcResponse> as fn(&'static str) -> _);
    black_box(
        ErrorObject::owned::<Value> as fn(i32, String, Option<Value>) -> ErrorObject<'static>,
    );
    black_box(serde_json::value::to_raw_value::<Value> as fn(&Value) -> Result<Box<RawValue>, _>);
}
