// MIT. Only at_1707920 models an RPC argument.
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

mod at_1707920 {
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    pub struct ParamsObject {
        pub bytes: alloy_primitives::Bytes,
    }
}

// Provide a second Bytes decode and a separate owner of io::Error.
// The skipped field is internal to this compiler experiment.
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Context {
    bytes: alloy_primitives::Bytes,
    id: u64,
    #[serde(skip)]
    error: Option<std::io::Error>,
}

#[inline(never)]
fn read(raw: &str) {
    let _ = std::hint::black_box(serde_json::from_str::<at_1707920::ParamsObject>(raw));
    let _ = std::hint::black_box(serde_json::from_str::<Context>(raw));
}

fn main() {
    read(std::hint::black_box("{}"));
}
