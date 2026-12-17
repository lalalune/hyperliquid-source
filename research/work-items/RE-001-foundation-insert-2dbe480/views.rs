// MIT. A concrete occupied-entry specialization in its own compilation unit.
#[path = "base/src/l1_map/entry.rs"]
pub mod entry;
mod drain;
type Key = u64;
type Value = std::collections::BTreeSet<u64>;

pub fn retain() {
    drain::retain();
}
