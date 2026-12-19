//! MIT. Layout hypothesis for the two-map account copied on L1Map misses.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
use l1_map::L1Map;

#[derive(Clone, Default)]
struct Positions {
    map: L1Map<u64, [u64; 8]>,
    total: u64,
}
#[derive(Clone)]
struct Time(i32, u32, u32);
impl Default for Time {
    fn default() -> Self {
        Self(0xf6401a, 0, 0)
    }
}
#[derive(Clone, Default)]
struct Days(L1Map<u64, [u64; 2]>);
#[derive(Clone, Default)]
pub struct Account {
    balance: i64,
    positions: Positions,
    days: Days,
    time: Time,
    volumes: (u64, u64),
    referral: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn target_offsets() {
        assert_eq!(size_of::<Account>(), 120);
        assert_eq!(size_of::<(u64, [u64; 8])>(), 72);
        assert_eq!(size_of::<(u64, [u64; 2])>(), 24);
        assert_eq!(size_of::<([u8; 20], Account)>(), 144);
        assert_eq!(offset_of!(Account, positions), 0);
        assert_eq!(offset_of!(Positions, total), 32);
        assert_eq!(offset_of!(Account, days), 40);
        assert_eq!(offset_of!(Account, balance), 72);
        assert_eq!(offset_of!(Account, volumes), 80);
        assert_eq!(offset_of!(Account, referral), 96);
        assert_eq!(offset_of!(Account, time), 104);
    }

    #[test]
    fn independent_maps() {
        for n in [0, 1, 64, 65] {
            for m in [0, 1, 64, 65] {
                let mut a = Account::default();
                a.balance = i64::MIN;
                a.positions.total = u64::MAX;
                for k in 0..n {
                    a.positions.map.insert(k, [k; 8]);
                }
                for k in 0..m {
                    a.days.0.insert(k, [k; 2]);
                }
                let mut b = a.clone();
                assert_eq!(b.balance, i64::MIN);
                assert_eq!(b.positions.total, u64::MAX);
                assert_eq!(b.time.0, 0xf6401a);
                assert_eq!(b.positions.map.is_large(), n > 64);
                assert_eq!(b.days.0.is_large(), m > 64);
                assert_eq!(a.positions.map, b.positions.map);
                assert_eq!(a.days.0, b.days.0);
                b.positions.map.insert(0, [99; 8]);
                b.days.0.insert(0, [99; 2]);
                assert_ne!(a.positions.map, b.positions.map);
                assert_ne!(a.days.0, b.days.0);
            }
        }
    }

    #[test]
    fn empty_trees_remain_trees() {
        let mut a = Account::default();
        a.positions.map = L1Map::Large(Default::default());
        a.days.0 = L1Map::Large(Default::default());
        let b = a.clone();
        assert!(b.positions.map.is_large() && b.positions.map.is_empty());
        assert!(b.days.0.is_large() && b.days.0.is_empty());
    }
}
