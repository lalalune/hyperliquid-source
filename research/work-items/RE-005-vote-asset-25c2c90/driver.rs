use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[cfg(not(control))]
struct AssetWire(u32);
#[derive(Serialize)]
#[cfg(control)]
#[serde(rename = "Unvalidated")]
struct AssetWire(u32);
#[derive(Serialize)]
struct User([u8; 20]);
#[derive(Serialize)]
enum VoteGlobalAction {
    B(User, Option<AssetWire>),
    A(User, bool),
    D(User, bool),
}
#[derive(Serialize)]
#[serde(tag = "type")]
enum Action {
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(VoteGlobalAction),
}
fn main() {
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    black_box(rmp_serde::to_vec_named::<Action> as fn(&_) -> _);
    black_box(serde_json::to_vec_pretty::<Action> as fn(&_) -> _);
}
