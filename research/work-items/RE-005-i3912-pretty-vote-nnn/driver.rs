use node115_alt_trading_action_serialize::vote_global::Quantity;
use serde::{__private229::ser::TaggedSerializer, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Named<'a> = TaggedSerializer<
    &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
>;
type Value = Option<Quantity>;

#[inline(never)]
#[cfg(not(propagate))]
fn vote_nnn(s: Named<'_>, v: &Value) {
    s.serialize_newtype_variant("VoteGlobalAction", 0, "nnn", v)
        .expect("writing a quantity into a byte vector");
}

#[inline(never)]
#[cfg(propagate)]
fn vote_nnn(s: Named<'_>, v: &Value) -> Result<(), serde_json::Error> {
    s.serialize_newtype_variant("VoteGlobalAction", 0, "nnn", v)
}

fn main() {
    black_box(vote_nnn as fn(_, _) -> _);
    use serde::ser::SerializeMap;
    type Map<'a> =
        serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    black_box(Map::serialize_entry::<str, Value> as fn(_, _, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
