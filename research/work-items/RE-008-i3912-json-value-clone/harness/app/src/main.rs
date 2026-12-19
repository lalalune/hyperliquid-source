// Harness for serde_json::Value::clone (preserve_order) and the indexmap clone code it reaches.
// It is built and read as an ELF; it is never run.
use serde_json::Value;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn c1(m: &Value) -> Value {
    m.clone()
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let v: Value = serde_json::from_str(&a[1]).unwrap();
    let x = c1(&v);
    std::process::exit(x.to_string().len() as i32);
}
