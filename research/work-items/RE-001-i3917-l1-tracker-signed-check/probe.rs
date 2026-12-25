//! RE-001 #3917 probe (MIT): voter membership test of the l1 RawSignatureTracker with unit key and unit value
//! (0x3f0ed80). Type and function names are inferred; only the layout and the code are evidence.
use bridge::small_map::SmallMap;

pub type Address = [u8; 20];

pub struct Signers {
    pub first: SmallMap<Address, ()>,
    pub second: SmallMap<Address, ()>,
}

pub struct UnitEntry {
    pub votes: SmallMap<(), Signers>,
    pub decided: Option<()>,
}

pub struct UnitTracker {
    pub name: String,
    pub entries: SmallMap<(), UnitEntry>,
}

#[inline]
fn signers(t: &UnitTracker) -> Option<&Signers> {
    let e = match &t.entries {
        SmallMap::Flat(rows) => rows.binary_search_by(|row| row.0.cmp(&())).ok().and_then(|i| rows.get(i)).map(|row| &row.1),
        SmallMap::Tree(tree) => tree.get(&()),
    }?;
    match &e.votes {
        SmallMap::Flat(rows) => rows.binary_search_by(|row| row.0.cmp(&())).ok().and_then(|i| rows.get(i)).map(|row| &row.1),
        SmallMap::Tree(tree) => tree.get(&()),
    }
}

#[inline]
fn holds(set: &SmallMap<Address, ()>, a: &Address) -> bool {
    match set {
        SmallMap::Flat(rows) => rows.binary_search_by(|row| row.0.cmp(a)).is_ok(),
        SmallMap::Tree(tree) => tree.contains_key(a),
    }
}

#[no_mangle]
pub fn has_signed(t: &UnitTracker, who: &(Option<Address>, Option<Address>)) -> bool {
    let (x, y) = *who;
    x.is_some_and(|a| signers(t).is_some_and(|s| holds(&s.first, &a))) || y.is_some_and(|b| signers(t).is_some_and(|s| holds(&s.second, &b)))
}

