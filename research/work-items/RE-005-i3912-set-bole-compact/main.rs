use node115_alt_trading_action_serialize::{types, Keyed};
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod vote_global {
    use super::types::{Index, DecimalString, Text, Address};
    use serde::Serialize;
    // INCLUDE
}
use vote_global::SetBole;
#[derive(Serialize)]
enum VoteGlobalAction {
    DD(SetBole),
}
#[derive(Serialize)]
#[serde(tag = "type")]
enum Action {
    Global(VoteGlobalAction),
}
#[derive(Serialize)]
struct Other {
    x: Option<u64>,
    y: Option<types::DecimalString>,
    z: Option<std::num::NonZeroU64>,
    a: types::Address,
    i: types::Index,
}
fn keyed(maps: &Keyed, file: std::fs::File) -> serde_json::Result<Vec<u8>> {
    serde_json::to_writer(std::io::BufWriter::new(file), maps)?;
    serde_json::to_vec(maps)
}
fn main() {
    use std::hint::black_box;
    type Sink<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::CompactFormatter>;
    black_box(keyed as fn(&_, _) -> _);
    black_box(serde_json::to_vec::<Action> as *const ());
    black_box(serde_json::to_vec::<Other> as *const ());
    black_box(SetBole::serialize::<Sink> as *const ());
    black_box(serde_json::to_vec_pretty::<Action> as *const ());
}
