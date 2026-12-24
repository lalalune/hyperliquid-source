// Clean-room harness, MIT. jsonrpsee-types 0.26.1 ErrorObject::owned with serde_json::Value data, as the
// evm-rpc write forwarder builds its error objects. owned::<Value> is called through a fn pointer so it stays an
// out-of-line instance; its callee serde_json::value::to_raw_value::<Value> is the compared function.
use jsonrpsee_types::{ErrorObject, ErrorObjectOwned};
use serde_json::Value;
use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn mk_err(code: i32, msg: String, data: Option<Value>) -> ErrorObjectOwned {
    let f: fn(i32, String, Option<Value>) -> ErrorObjectOwned = ErrorObject::owned::<Value>;
    black_box(f)(code, msg, data)
}

fn main() {
    let n = std::env::args().count() as i32;
    let e = mk_err(black_box(n), String::from("x"), black_box(Some(Value::Null)));
    black_box(e);
}
