//! RE-010 probe: keep jsonrpsee-core 0.26.1 MethodResponse::into_json out of line (node 115 0x2f1cd60).
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use jsonrpsee_core::server::MethodResponse;
use serde_json::value::RawValue;

#[no_mangle]
pub extern "C" fn probe_into_json() -> fn(MethodResponse) -> Box<RawValue> {
    std::hint::black_box(MethodResponse::into_json)
}
