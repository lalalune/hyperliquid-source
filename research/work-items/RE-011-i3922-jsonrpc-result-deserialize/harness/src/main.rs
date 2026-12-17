// Clean-room harness for the node 115 JsonRpcResult deserializer FDEs (evm-rpc, Refs 3922). MIT.
// parse_resp deserializes a placeholder outer response that flattens JsonRpcResult; the outer
// fields are not claims (variants.py swaps them). drop_174d1d0 keeps the Result drop users.
// The u_* functions are extra drop users in the same module; variants.py removes them
// to show they decide which callees stay outlined.
use std::hint::black_box;
use std::mem::ManuallyDrop;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod rpc {
    use alloy_primitives::B256;
    use serde::Deserialize;
    use serde_json::Value;
    use std::mem::ManuallyDrop;

    #[derive(Deserialize, Debug)]
    pub struct JsonRpcError {
        pub code: i64,
        pub message: String,
        pub data: Option<Value>,
    }

    #[derive(Deserialize, Debug)]
    #[serde(untagged)]
    pub enum JsonRpcResult {
        Result { result: B256 },
        Error { error: JsonRpcError },
    }

    pub type R = Result<JsonRpcResult, serde_json::Error>;

    #[derive(Deserialize, Debug)]
    pub struct JsonRpcResponse {
        pub jsonrpc: String,
        pub id: u64,
        #[serde(flatten)]
        pub result: JsonRpcResult,
    }

    #[no_mangle]
    #[inline(never)]
    pub fn parse_resp(b: &[u8]) -> Result<JsonRpcResponse, serde_json::Error> {
        serde_json::from_slice(b)
    }

    #[no_mangle]
    #[inline(never)]
    pub fn drop_174d1d0(r: &mut ManuallyDrop<R>) {
        unsafe { ManuallyDrop::drop(r) }
    }

    #[no_mangle]
    #[inline(never)]
    pub fn parse_value(v: Value) -> R {
        serde_json::from_value(v)
    }

    #[no_mangle] // user:value
    #[inline(never)] // user:value
    pub fn u_value(r: &mut ManuallyDrop<Value>) { unsafe { ManuallyDrop::drop(r) } } // user:value
    #[no_mangle] // user:value
    #[inline(never)] // user:value
    pub fn u_pair(r: &mut ManuallyDrop<(Value, Value)>) { unsafe { ManuallyDrop::drop(r) } } // user:value
    #[no_mangle] // user:value
    #[inline(never)] // user:value
    pub fn u_vec(r: &mut ManuallyDrop<Vec<Value>>) { unsafe { ManuallyDrop::drop(r) } } // user:value
    #[no_mangle] // user:io
    #[inline(never)] // user:io
    pub fn u_io(r: &mut ManuallyDrop<std::io::Error>) { unsafe { ManuallyDrop::drop(r) } } // user:io
}

fn main() {
    let p: *mut ManuallyDrop<rpc::R> = black_box(std::ptr::null_mut());
    if black_box(false) {
        unsafe { rpc::drop_174d1d0(&mut *p) };
        let _ = black_box(rpc::parse_resp(black_box(&[])));
        let _ = black_box(rpc::parse_value(black_box(serde_json::Value::Null)));
        unsafe { rpc::u_value(&mut *(p as *mut _)) }; // user:value
        unsafe { rpc::u_pair(&mut *(p as *mut _)) }; // user:value
        unsafe { rpc::u_vec(&mut *(p as *mut _)) }; // user:value
        unsafe { rpc::u_io(&mut *(p as *mut _)) }; // user:io
    }
}
