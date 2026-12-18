#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Key<const N: usize>(pub [u8; N]);
impl<const N: usize> std::hash::Hash for Key<N> {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
pub type Address = Key<20>;
#[inline(never)]
pub fn add(v: &mut Vec<Address>, a: Address) {
    v.push(a)
}

#[inline(never)]
pub fn append(v: &mut Vec<u64>, item: u64) {
    v.push(item)
}
use chrono::NaiveDateTime as DT;
pub struct Agent {
    pub name: String,
    pub until: Option<DT>,
    pub address: Address,
}
pub struct Primary {
    pub until: Option<DT>,
    pub address: Address,
}

use indexmap::IndexMap;
#[inline(never)]
pub fn filter_named(rows: &mut IndexMap<Address, Vec<Agent>>) {
    rows.retain(|_, v| !v.is_empty())
}
#[inline(never)]
pub fn filter_main(rows: &mut IndexMap<Address, Primary>) {
    rows.retain(|_, v| v.until.is_some())
}
#[inline(never)]
pub fn filter_links(rows: &mut IndexMap<Address, Address>) {
    rows.retain(|k, v| k != v)
}
#[inline(never)]
pub fn filter_nonce(rows: &mut IndexMap<[u8; 20], std::collections::VecDeque<u64>>) {
    rows.retain(|_, v| !v.is_empty())
}

// A second user of the IndexMap bucket rebuild in the library crate.
#[inline(never)]
pub fn retain_large_sets(
    rows: &mut indexmap::IndexMap<
        Address,
        std::collections::BTreeSet<(Address, chrono::NaiveDateTime)>,
    >,
    minimum: usize,
) {
    rows.retain(|_, set| set.len() >= minimum);
}

#[allow(dead_code)]
mod cadence;
pub use cadence::duration_from_seconds as seconds;

pub fn deadline(start: &DT, secs: f64) -> DT {
    start
        .checked_add_signed(chrono::TimeDelta::nanoseconds(
            seconds(secs).as_nanos().min(i64::MAX as u128) as i64,
        ))
        .unwrap_or(DT::MAX)
}
