use indexmap::IndexMap;
use serde::{Serialize, Serializer};
use serde_json::ser::PrettyFormatter;
use std::hint::black_box;
type Pretty<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
#[derive(Serialize)]
struct Asset(u64);
#[derive(Serialize)]
struct Quantity(u64);
#[derive(Serialize)]
struct Fee<'a>(&'a FeePerGas);
struct FeePerGas(u128);
impl Serialize for FeePerGas {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        ruint::aliases::U128::from(self.0).serialize(s)
    }
}
fn main() {
    use serde::ser::SerializeMap;
    type Fields<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
    black_box(Fields::serialize_key::<str> as *const ());
    black_box(Fields::serialize_entry::<str, Fee> as *const ());
    black_box(FeePerGas::serialize::<Pretty> as *const ());
    black_box(Pretty::collect_seq::<&IndexMap<Asset, Quantity>> as *const ());
    black_box(Pretty::collect_seq::<&IndexMap<Asset, f64>> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}
