// MIT. A concrete occupied-entry specialization in its own compilation unit.
#[path = "base/src/l1_map/entry.rs"]
pub mod entry;
mod drain;
type Key = [u8;20];
type Value = std::collections::BTreeSet<u64>;

pub fn retain() {
    drain::retain();
}
