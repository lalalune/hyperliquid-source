#![forbid(unsafe_code)]
use consensus_json_batch32::*;
use serde::Serialize;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Serialize)]
struct SecondCaller {
    a: Opaque<32>,
    b: Opaque8<2>,
    c: Opaque8<1>,
    d: Opaque<20>,
}

fn pin_val<T: Serialize>() {
    black_box(<T as Serialize>::serialize::<serde_json::value::Serializer> as fn(&T, serde_json::value::Serializer) -> Result<serde_json::Value, _>);
}
fn de_rmp(b: &[u8]) -> Result<SentryIps, rmp_serde::decode::Error> { rmp_serde::from_slice(b) }

#[derive(serde::Deserialize)] struct ValidatorConfig { key: u64, #[serde(default = "no_ips")] sentry_ips: SentryIps }
fn no_ips() -> SentryIps { SentryIps(Vec::new()) }
fn de_vc(b: &[u8]) -> Result<ValidatorConfig, rmp_serde::decode::Error> { rmp_serde::from_slice(b) }
fn main() {
    black_box(de_vc as fn(&[u8]) -> _);
    pin_val::<ConsensusEpochStakes>();
    pin_val::<ConsensusVotePayload>();
    pin_val::<SecondCaller>();
    black_box(de_rmp as fn(&[u8]) -> _);
}
