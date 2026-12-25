#![allow(dead_code)]
// StateA is a second field caller with a different key.
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Abstraction {
    E,
    I,
    Z,
    U,
    P,
}
#[derive(Serialize)]
struct AgentSetAbstractionAction {
    abstraction: Abstraction,
}
#[derive(Serialize)]
struct StateA {
    r: u64,
    a: Abstraction,
    s: Vec<u64>,
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Action {
    AgentSetAbstraction(AgentSetAbstractionAction),
    Other(AgentSetAbstractionAction),
}
fn named<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec_named(a)
}
fn owned<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    let mut w = Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut w)?;
    Ok(w.into_inner())
}
fn main() {
    black_box(named::<Action> as fn(&_) -> _);
    black_box(owned::<Action> as fn(&_) -> _);
    black_box(named::<StateA> as fn(&_) -> _);
    black_box(owned::<StateA> as fn(&_) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
