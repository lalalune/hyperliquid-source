#![forbid(unsafe_code)]
use node115_base::{l1_map::L1Map, time::Sample};
use std::{
    collections::{btree_map, vec_deque},
    num::NonZeroU64,
};
use votes::{Address, Row, Vote};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Only the map at +16 and period at +48 are read by this function.
#[repr(C)]
pub struct Rate {
    value: Option<f64>,
    map: L1Map<Address, Vote>,
    period: NonZeroU64,
    last: u64,
}

// Keep the tree operation at the call boundary observed at 0x36742cc.
#[inline(never)]
fn tree_next_rate<'a>(
    iter: &mut btree_map::Iter<'a, Address, Vote>,
) -> Option<(&'a Address, &'a Vote)> {
    iter.next()
}

enum Votes<'a> {
    Small(vec_deque::Iter<'a, Row>),
    Large(btree_map::Iter<'a, Address, Vote>),
}

impl<'a> Iterator for Votes<'a> {
    type Item = (&'a Address, &'a Vote);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(rows) => tree_next_rate(rows),
        }
    }
}

#[inline(never)]
pub fn partition_rate(rate: &Rate, now: Sample) -> (Vec<Row>, Vec<Row>) {
    let mut expired = Vec::new();
    let mut current = Vec::new();
    let seconds = rate.period.get() as f64 / 1000.0;
    #[cfg(not(branch_control))]
    let seconds = std::hint::select_unpredictable(seconds.is_finite(), seconds, 0.0);
    #[cfg(branch_control)]
    let seconds = if seconds.is_finite() { seconds } else { 0.0 };
    let window = seconds * 1.1;
    let ttl = if window.is_finite() { window } else { 0.0 };

    let rows = match &rate.map {
        L1Map::Small(rows) => Votes::Small(rows.iter()),
        L1Map::Large(rows) => Votes::Large(rows.iter()),
    };
    for (k, v) in rows {
        let (k, v) = (*k, *v);
        if v.1 + ttl > now {
            current.push((k, v));
        } else {
            expired.push((k, v));
        }
    }
    (current, expired)
}

fn main() {
    let now = Sample(Default::default());
    let mut rate = Rate {
        value: None,
        map: L1Map::new(),
        period: NonZeroU64::new(1000).unwrap(),
        last: 0,
    };
    rate.map.insert(Address([1; 20]), (1.5, now));
    // Exercise the Rust function-pointer ABI at the observed return boundary.
    #[cfg(not(direct_control))]
    let split: fn(&Rate, Sample) -> (Vec<Row>, Vec<Row>) = std::hint::black_box(partition_rate);
    #[cfg(direct_control)]
    let split = partition_rate;
    let (current, expired) = split(&rate, now + 1.1);
    assert!(current.is_empty());
    assert_eq!(expired.len(), 1);
}

#[cfg(test)]
mod tests;
