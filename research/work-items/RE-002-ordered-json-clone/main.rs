#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
fn main() {
    use serde_json::{Value, Map};
    std::hint::black_box(Value::clone as *const ());
    std::hint::black_box(Map::<String, Value>::clone as *const ());
    std::hint::black_box(serde_json::from_slice::<Value> as *const ());
}
