#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(serde::Deserialize)]
struct ParamsObject {
    bytes: alloy_primitives::Bytes,
}
fn main() {
    std::hint::black_box(
        serde_json::from_str::<ParamsObject>(std::hint::black_box("{}"))
            .unwrap()
            .bytes,
    );
}
