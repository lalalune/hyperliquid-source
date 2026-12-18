use node115_alt_trading_action_deserialize::Action;
mod maps;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn a(b: &[u8]) -> serde_json::Result<Action> {
    serde_json::from_slice(b)
}
fn s(b: &str) -> serde_json::Result<Action> {
    serde_json::from_str(b)
}
fn v(b: serde_json::Value) -> serde_json::Result<Action> {
    serde_json::from_value(b)
}
fn m(b: &[u8]) -> Result<Action, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
fn r(b: std::io::BufReader<std::fs::File>) -> Result<Action, rmp_serde::decode::Error> {
    rmp_serde::from_read(b)
}
fn main() { maps::keep();
    black_box(a as fn(_) -> _);
    black_box(s as fn(_) -> _);
    black_box(v as fn(_) -> _);
    black_box(m as fn(_) -> _);
    black_box(r as fn(_) -> _);
}
