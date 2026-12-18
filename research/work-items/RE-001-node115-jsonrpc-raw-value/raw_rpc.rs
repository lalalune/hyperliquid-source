use jsonrpsee_types::ErrorObject;
use serde_json::value::{to_raw_value, RawValue};
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn reserve(v: &mut Vec<u8>, n: usize) {
    v.reserve(n)
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<serde_json::Result<Box<RawValue>>> as *const ());
    std::hint::black_box(
        ErrorObject::owned::<Box<RawValue>> as fn(i32, String, Option<Box<RawValue>>) -> _,
    );
    std::hint::black_box(
        ErrorObject::owned::<&RawValue> as fn(i32, String, Option<&'static RawValue>) -> _,
    );
    std::hint::black_box(to_raw_value::<Box<RawValue>> as fn(_) -> _);
}
