use node115_alt_trading_action_serialize::deploy::Hip3DeployAction;
#[derive(serde::Serialize)]
#[serde(tag = "type")]
enum Envelope {
    Hip3Deploy(Hip3DeployAction),
    Other(u64),
}
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn named(a: &Envelope) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn owned(a: &Envelope) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new());
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn main() {
    black_box(named as fn(&_) -> _);
    black_box(owned as fn(&_) -> _);
}
