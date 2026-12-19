use node115_alt_trading_action_serialize::{hex, types::Oid};
use serde::{
    ser::{SerializeMap, Serializer},
    Serialize,
};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
// Use the default compact methods with a local formatter type to keep escape calls direct.
struct Compact;
impl serde_json::ser::Formatter for Compact {}
type J<'a> = <&'a mut serde_json::Serializer<&'a mut Vec<u8>, Compact> as Serializer>::SerializeMap;
type P<'a> = <&'a mut serde_json::Serializer<&'a mut Vec<u8>,serde_json::ser::PrettyFormatter<'a>> as Serializer>::SerializeMap;
struct Cloid([u8; 16]);
impl Serialize for Cloid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bytes = &self.0;
        hex::serialize_raw(&mut [0; 34], bytes, s)
    }
}
#[derive(Serialize)]
#[serde(untagged)]
enum OrderId {
    Oid(Oid),
    Cloid(Cloid),
}
// Only the pointer and length slots are observed. This projection is for in-memory JSON.
struct Data {
    bytes: Vec<u8>,
    shared: usize,
}
#[inline(never)]
fn write_data<S: Serializer>(bytes: &[u8], s: S) -> S::Ok {
    hex::serialize_text(bytes, s).expect("in-memory JSON output")
}
impl Serialize for Data {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Ok(write_data(&self.bytes, s))
    }
}
fn main() {
    black_box(J::serialize_entry::<str, OrderId> as fn(_, _, _) -> _);
    black_box(P::serialize_entry::<str, OrderId> as fn(_, _, _) -> _);
    black_box(J::serialize_entry::<str, Data> as fn(_, _, _) -> _);

    black_box(
        hex::serialize_raw::<&mut serde_json::Serializer<&mut Vec<u8>, Compact>>
            as fn(_, _, _) -> _,
    );
    black_box(
        hex::serialize_raw::<
            &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
        > as fn(_, _, _) -> _,
    );
    black_box(Vec::<u64>::reserve as fn(_, _));
}
