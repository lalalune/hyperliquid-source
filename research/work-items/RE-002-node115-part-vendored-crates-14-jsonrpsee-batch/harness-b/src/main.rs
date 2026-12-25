// Probe for node #115 jsonrpsee-core 0.26.1 / jsonrpsee-types 0.26.1 / serde_json 1.0.154 instances.
// The call sites in main are a build device that instantiates the generic code; they are not a claim about #115 source.
use jsonrpsee_core::server::{MethodResponse, BatchResponseBuilder};
use jsonrpsee_types::{Id, ResponsePayload, ErrorObjectOwned};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn errs(id: Id<'static>, code: i32) -> MethodResponse {
    MethodResponse::error(id, ErrorObjectOwned::owned(code, "boom", None::<()>))
}
#[inline(never)]
fn ok_val(id: Id<'static>, v: serde_json::Value, max: usize) -> MethodResponse {
    MethodResponse::response(id, ResponsePayload::success(v).into(), max)
}
#[inline(never)]
fn ok_str(id: Id<'static>, v: String, max: usize) -> MethodResponse {
    MethodResponse::response(id, ResponsePayload::success(v).into(), max)
}
fn main() {
    let n: usize = black_box(std::env::args().count());
    let mut b = BatchResponseBuilder::new_with_limit(n * 100);
    let r = errs(Id::Number(n as u64), -32000);
    let _ = b.append(r);
    let _ = b.append(ok_val(Id::Str("a".into()), serde_json::json!({"x": n}), n));
    let _ = b.append(ok_str(Id::Null, "s".repeat(n), n));
    let mut m = jsonrpsee_core::server::RpcModule::new(());
    let _ = m.register_method("a_method", |_, _, _| "x");
    let mut m2 = jsonrpsee_core::server::RpcModule::new(());
    let _ = m2.register_method("b_method", |_, _, _| 7u64);
    let _ = m.merge(m2);
    let mut methods: jsonrpsee_core::server::Methods = m.into();
    let _ = black_box(methods.verify_method_name("c_method"));
    black_box(methods.method("a_method").is_some());
    let out = b.finish();
    black_box(MethodResponse::from_batch(out).into_json());
}
