//! RE-008. Unequal heartbeat sort and tree bodies. Compiled only.
//! A B-tree supplies already looked-up data and age in this layout experiment.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
type Key = [u8; 20];
#[derive(Copy, Clone, Debug)]
pub enum Value {
    Missing,
    Age(f64),
    Ratio(f64),
}
pub type Row = (Key, Value);
pub enum ResultMap {
    Ring(VecDeque<Row>),
    Tree(BTreeMap<Key, Value>),
}
#[derive(Clone, Copy)]
pub struct Input {
    pub numerator: f64,
    pub denominator: f64,
    pub age: f64,
}
#[inline(never)]
pub fn row(key: &Key, map: &BTreeMap<Key, Input>, threshold: &f64, config: &bool) -> Option<Row> {
    let Some(input) = map.get(key) else {
        return Some((*key, Value::Missing));
    };
    let v = if input.denominator == 0.0 {
        0.0
    } else {
        assert!(input.denominator > 0.0);
        input.numerator / input.denominator
    };
    let v = if v.is_finite() && v >= 0.0 { v } else { 0.0 };
    if v > *threshold && !config {
        Some((*key, Value::Ratio(v)))
    } else if input.age > 180.0 {
        Some((*key, Value::Age(input.age)))
    } else {
        None
    }
}
mod sort {
    use super::*;
    #[inline(never)]
    pub fn normalize(it: impl Iterator<Item = Row>) -> ResultMap {
        let mut v: Vec<Row> = it.collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        if v.len() > 64 {
            ResultMap::Tree(v.into_iter().collect())
        } else {
            let mut q = VecDeque::from(v);
            q.shrink_to_fit();
            ResultMap::Ring(q)
        }
    }
}
use sort::normalize;
#[inline(never)]
pub fn query(
    keys: &BTreeSet<Key>,
    map: &BTreeMap<Key, Input>,
    threshold: &f64,
    config: &bool,
) -> ResultMap {
    normalize(
        keys.iter()
            .filter_map(move |k| row(k, map, threshold, config)),
    )
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(query as *const ());
}
