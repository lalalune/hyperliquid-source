use std::cmp::Ordering;
use std::collections::BTreeSet;

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct NameAndDescription(String, String);

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Fields {
    outcome: u64,
    settle_fraction: String,
    details: String,
    name_and_description: NameAndDescription,
    side_names: [String; 2],
}

#[derive(Eq, PartialEq, PartialOrd)]
pub struct OutcomeSettlement(Fields);
impl Ord for OutcomeSettlement {
    fn cmp(&self, b: &Self) -> Ordering {
        self.0.cmp(&b.0)
    }
}
pub fn insert(x: &mut BTreeSet<OutcomeSettlement>, y: OutcomeSettlement) -> bool {
    x.insert(y)
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(insert as fn(&mut BTreeSet<OutcomeSettlement>, OutcomeSettlement) -> bool);
}
