use node115_alt_trading_action_serialize::vote_global::VoteGlobalAction;
#[derive(serde::Serialize)]
#[serde(tag = "type")]
enum Envelope {
    VoteGlobalAction(VoteGlobalAction),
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
    use node115_alt_trading_action_serialize::{
        types::{Index, Text},
        vote_global::PerpCoin,
    };
    black_box(rmp_serde::to_vec_named::<Collect<Index, bool>> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<Collect<Text, Option<Text>>> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<Collect<PerpCoin, Option<Text>>> as fn(&_) -> _);
    black_box(named as fn(&_) -> _);
    black_box(owned as fn(&_) -> _);
}

// Preserve the normal Rust return convention at a separate use site.
struct Collect<K, V>(K, V);

impl<K: Serialize, V: Serialize> Serialize for Collect<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use node115_alt_trading_action_serialize::types::{Rows, SmallIter};
        black_box(S::collect_seq::<Rows<SmallIter<'_, K, V>>> as fn(_, _) -> _);
        s.serialize_unit()
    }
}
