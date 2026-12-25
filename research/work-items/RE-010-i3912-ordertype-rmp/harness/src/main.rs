use node115_alt_trading_action_serialize::types::{Order, OrderTypeWire};
use node115_alt_trading_action_serialize::Action;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn f(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn g(a: &OrderTypeWire) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn h(a: &Order) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn main() {
    black_box(f as fn(&_) -> _);
    black_box(g as fn(&_) -> _);
    black_box(h as fn(&_) -> _);
}
