//! Other users of the same map instances. Not compared.
use base::{l1_map::L1Map, observer::Observer};
use chrono::NaiveDate;

#[inline(never)]
pub fn total<K>(map: &L1Map<K, Observer>, f: fn(&K)) -> u64 {
    let mut n = 0u64;
    for (key, observer) in map.rows() {
        f(key);
        n = n.wrapping_add(observer.count);
    }
    n
}

#[inline(never)]
pub fn spread<K>(map: L1Map<NaiveDate, Vec<(u64, K)>>, f: fn(NaiveDate, Vec<(u64, K)>)) {
    for (date, rows) in map {
        f(date, rows);
    }
}
