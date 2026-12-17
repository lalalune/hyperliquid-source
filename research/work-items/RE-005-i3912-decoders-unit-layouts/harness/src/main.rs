//! Two decoders of `Action` payloads beside ordered maps.
//!
//! rustc merges the smallest codegen units into those they share inlined code with. With the maps present, three
//! units keep the collection code apart, and the decoders join the buffered-content code of serde.
mod maps;
use node115_alt_trading_action_deserialize::{deploy::SpotDeployAction, user::UserOutcomeAction};
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum Small {
    UserOutcome(UserOutcomeAction),
    SpotDeploy(SpotDeployAction),
}
fn a(b: &[u8]) -> serde_json::Result<Small> {
    serde_json::from_slice(b)
}
fn m(b: &[u8]) -> Result<Small, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
fn main() {
    maps::keep();
    black_box(a as fn(_) -> _);
    black_box(m as fn(_) -> _);
}
