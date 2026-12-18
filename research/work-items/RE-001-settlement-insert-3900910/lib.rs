#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::BTreeMap;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Labels(String, String);

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Fields(u64, String, String, Labels, [String; 2]);

#[derive(PartialEq, Eq, PartialOrd)]
pub struct Item(Fields);

impl Ord for Item {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(BTreeMap::<Item, ()>::insert as *const ());
}

fn main() {
    anchor()
}
