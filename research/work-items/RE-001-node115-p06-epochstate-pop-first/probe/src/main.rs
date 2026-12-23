use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU64;
pub type Addr = [u8; 20];
mod l1_map;
use l1_map::L1Map;
pub struct HeightMap { pub inner: BTreeMap<u64, u64> }
impl Clone for HeightMap { fn clone(&self) -> Self { HeightMap { inner: self.inner.clone() } } }
pub struct AddrSet { pub inner: L1Map<Addr, (NonZeroU64, NonZeroU64)> }
impl Clone for AddrSet { fn clone(&self) -> Self { AddrSet { inner: self.inner.clone() } } }
#[derive(Clone)]
pub struct Item { pub a: Option<u64>, pub set: AddrSet, pub map: HeightMap }
pub struct Tracker<V> { pub history: L1Map<u64, V>, pub height: u64, pub other: u64, pub current: V, pub max: usize }
impl<V: Clone> Tracker<V> {
    #[inline(never)]
    pub fn record(&mut self, h: u64) {
        self.history.insert(h, self.current.clone());
        while self.history.len() > self.max { self.history.pop_first(); }
    }
}
#[unsafe(no_mangle)] pub fn pa(t: &mut Tracker<BTreeSet<Addr>>, h: u64) { t.height = h; t.record(h) }
#[unsafe(no_mangle)] pub fn pb(t: &mut Tracker<Item>, h: u64) { t.height = h; t.record(h) }
#[unsafe(no_mangle)] pub fn da(a: BTreeSet<Addr>, b: BTreeSet<Addr>) { drop(a); drop(b) }
#[unsafe(no_mangle)] pub fn db(a: Item, b: Item) { drop(a); drop(b) }
pub struct ValidatorState { pub delegations: L1Map<[u8; 20], (Vec<u8>, L1Map<u64, Vec<u64>>)>, pub hot: [u8; 20], pub cold: [u8; 20] }
pub struct Time { pub d: i32, pub s: u32, pub f: u32 }
pub struct EpochState { pub validators: L1Map<[u8; 32], ValidatorState>, pub start: Time }
pub struct BridgeEpoch(pub u64);
#[unsafe(no_mangle)] pub fn pe(t: &mut L1Map<u64, EpochState>) -> usize { let r = t.pop_first(); let n = r.is_some() as usize; drop(r); n }
fn main() {
    std::hint::black_box(pe as fn(&mut L1Map<u64, EpochState>) -> usize);
    use std::hint::black_box as bb;
    let e = || Item { a: None, set: AddrSet { inner: L1Map::Small(VecDeque::new()) }, map: HeightMap { inner: BTreeMap::new() } };
    let mut a = Tracker { history: L1Map::Small(VecDeque::new()), height: 0, other: 0, current: BTreeSet::new(), max: bb(4) };
    let mut b = Tracker { history: L1Map::Small(VecDeque::new()), height: 0, other: 0, current: e(), max: bb(4) };
    bb(pa as fn(&mut Tracker<BTreeSet<Addr>>, u64))(&mut a, bb(7));
    bb(pb as fn(&mut Tracker<Item>, u64))(&mut b, bb(7));
    bb(da as fn(BTreeSet<Addr>, BTreeSet<Addr>))(BTreeSet::new(), BTreeSet::new());
    bb(db as fn(Item, Item))(e(), e());
}
