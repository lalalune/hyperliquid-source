use serde::Serialize;
use std::collections::BTreeSet;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = cons::Address;

type Map<V> = cons::L1Map<Key, V>;
#[repr(C)]
pub struct Stakes {
    validator_to_stake: Map<u64>,
    hard_validators: BTreeSet<Key>,
}
#[derive(Serialize)]
pub struct State {
    stakes: Option<Stakes>,
    jailed_validators: Option<BTreeSet<Key>>,
}
#[no_mangle]
pub fn value(s: &State) -> serde_json::Result<serde_json::Value> {
    serde_json::to_value(s)
}
impl Serialize for Stakes {
    #[cfg_attr(not(plain), inline(always))]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut map = s.serialize_struct("Stakes", 2)?;
        map.serialize_field("validator_to_stake", &self.validator_to_stake)?;
        map.serialize_field("hard_validators", &self.hard_validators)?;
        map.end()
    }
}
fn main() {
    std::hint::black_box((value as fn(&State) -> _, parse as fn(&str) -> _));
}
fn parse(s: &str) -> serde_json::Result<serde_json::Value> {
    serde_json::from_str(s)
}
