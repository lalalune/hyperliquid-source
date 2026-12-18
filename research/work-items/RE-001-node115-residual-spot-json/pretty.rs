use serde::Serialize;
use std::hint::black_box;
#[derive(Serialize)]
struct Time(chrono::NaiveDateTime);
#[derive(Serialize)]
struct SideMap([Option<std::num::NonZeroU64>; 2]);
#[derive(Serialize)]
struct SpotInfo {
    tokens: SideMap,
    deploy_time: Time,
}
#[derive(Serialize)]
struct Version {
    version: u64,
    time: Time,
}
fn main() {
    black_box(serde_json::to_vec_pretty::<Vec<SpotInfo>> as fn(_) -> _);
    black_box(serde_json::to_vec_pretty::<Vec<Version>> as fn(_) -> _);
    black_box(serde_json::to_vec_pretty::<SpotInfo> as fn(_) -> _);
    black_box(serde_json::to_vec_pretty::<Version> as fn(_) -> _);
}
