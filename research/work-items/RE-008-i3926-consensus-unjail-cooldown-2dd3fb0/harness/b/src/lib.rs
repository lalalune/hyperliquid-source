#![forbid(unsafe_code)]
use cons_unjail_ext::{L1Map, Sample};
use std::collections::BTreeSet;
use std::hint::black_box;

pub type Address = [u8; 20];

pub const UNJAIL_COOLDOWN_SECS: f64 = 900.0;

#[repr(C)]
pub struct ValidatorJailState {
    pub active: Option<Vec<u8>>,
    pub pad1: [u64; 3],
    pub unjail_times: Option<L1Map<Address, Sample>>,
    pub pad2: [u64; 9],
    pub jailed: BTreeSet<Address>,
}

#[inline(never)]
pub fn eval_unjail_predicate<'a>(
    state: &'a ValidatorJailState,
    now: &'a Sample,
    validator: &Address,
) -> bool {
    let pred = |val: &Address| -> bool {
        if state.active.is_none() {
            return true;
        }
        if state.jailed.contains(val) {
            return false;
        }
        let Some(map) = &state.unjail_times else {
            return true;
        };
        let Some(&t) = map.get(val) else {
            return true;
        };
        t + UNJAIL_COOLDOWN_SECS <= *now
    };
    let outer = |val: &Address| -> bool { pred(val) };
    let p: &dyn Fn(&Address) -> bool = &outer;
    black_box(p)(validator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;
    use std::collections::{BTreeMap, VecDeque};

    fn ts(sec: u32) -> Sample {
        Sample(
            NaiveDate::from_ymd_opt(2025, 1, 1)
                .unwrap()
                .and_hms_opt(0, sec / 60, sec % 60)
                .unwrap(),
        )
    }

    #[test]
    fn inactive_allows_even_jailed() {
        let mut jailed = BTreeSet::new();
        let addr = [7u8; 20];
        jailed.insert(addr);
        let st = ValidatorJailState {
            active: None,
            pad1: [0; 3],
            unjail_times: None,
            pad2: [0; 9],
            jailed,
        };
        assert!(eval_unjail_predicate(&st, &ts(0), &addr));
    }

    #[test]
    fn jailed_returns_false_when_active() {
        let mut jailed = BTreeSet::new();
        let addr = [9u8; 20];
        jailed.insert(addr);
        let st = ValidatorJailState {
            active: Some(vec![1]),
            pad1: [0; 3],
            unjail_times: None,
            pad2: [0; 9],
            jailed,
        };
        assert!(!eval_unjail_predicate(&st, &ts(1000), &addr));
    }

    #[test]
    fn small_and_large_map_enforce_900s_cooldown() {
        let addr = [3u8; 20];
        let other = [4u8; 20];
        let mut vd = VecDeque::new();
        vd.push_back((addr, ts(100)));
        let st_small = ValidatorJailState {
            active: Some(vec![1]),
            pad1: [0; 3],
            unjail_times: Some(L1Map::Small(vd)),
            pad2: [0; 9],
            jailed: BTreeSet::new(),
        };
        assert!(!eval_unjail_predicate(&st_small, &ts(999), &addr));
        assert!(eval_unjail_predicate(&st_small, &ts(1000), &addr));
        assert!(eval_unjail_predicate(&st_small, &ts(100), &other));

        let mut bm = BTreeMap::new();
        bm.insert(addr, ts(100));
        let st_large = ValidatorJailState {
            active: Some(vec![1]),
            pad1: [0; 3],
            unjail_times: Some(L1Map::Large(bm)),
            pad2: [0; 9],
            jailed: BTreeSet::new(),
        };
        assert!(!eval_unjail_predicate(&st_large, &ts(999), &addr));
        assert!(eval_unjail_predicate(&st_large, &ts(1000), &addr));
    }
}
