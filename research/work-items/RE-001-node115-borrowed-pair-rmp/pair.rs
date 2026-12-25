use node115_alt_trading_action_serialize::types::Address;
use serde::{ser::SerializeTuple, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
type Owned = rmp_serde::Serializer<Vec<u8>>;
type Pair = (Address, Time);
fn main() {
    black_box(Vec::<u8>::reserve as *const ());
    black_box(<[Pair]>::serialize::<&mut Owned> as *const ());
    black_box(Vec::<Pair>::serialize::<&mut Owned> as *const ());
    black_box(<<&mut Owned as Serializer>::SerializeTuple as SerializeTuple>::end as *const ());
    black_box(<(Time, u64)>::serialize::<&mut Owned> as *const ());
    black_box(<(u64, Time)>::serialize::<&mut Owned> as *const ());
    black_box(<(String, Time)>::serialize::<&mut Owned> as *const ());
    black_box(<std::collections::VecDeque<Pair>>::serialize::<&mut Owned> as *const ());
    black_box(<std::collections::BTreeSet<Pair>>::serialize::<&mut Owned> as *const ());
    black_box(rmp::encode::write_array_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_uint::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_str::<Vec<u8>> as *const ());
}
