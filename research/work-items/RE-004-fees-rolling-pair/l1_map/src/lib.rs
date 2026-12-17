use chrono::NaiveDate;
use std::collections::{BTreeMap, VecDeque};

unsafe extern "Rust" {
    #[cold]
    fn report_overflow_ext(kind: u8, loc: &'static std::panic::Location<'static>);
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl L1Map<NaiveDate, (u64, u64)> {
    pub fn get(&self, key: &NaiveDate) -> Option<&(u64, u64)> {
        match self {
            Self::Small(q) => q
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| q.get(i))
                .map(|(_, v)| v),
            Self::Large(m) => m.get(key),
        }
    }
}

pub fn add_notional(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(s) => s,
        None => {
            unsafe { report_overflow_ext(0, std::panic::Location::caller()) };
            a.saturating_add(b)
        }
    }
}

pub fn add_pair(a: &mut (u64, u64), b: &(u64, u64)) {
    a.0 = add_notional(a.0, b.0);
    a.1 = add_notional(a.1, b.1);
}
