use jsonrpsee_core::server::{MethodResponse, ResponsePayload};
use jsonrpsee_types::Id;
pub fn resp_u64(id: Id<'static>, v: u64, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_str(id: Id<'static>, v: String, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_vec(id: Id<'static>, v: Vec<String>, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_json(id: Id<'static>, v: serde_json::Value, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn grow64(v: &mut Vec<u64>, n: usize) { v.reserve(n) }
pub fn grow24(v: &mut Vec<[u8; 24]>, n: usize) { v.reserve(n) }
