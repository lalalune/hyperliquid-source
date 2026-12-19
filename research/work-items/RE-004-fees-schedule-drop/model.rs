#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
type User = [u8; 20];
enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
struct L1Map<K, V>(Store<K, V>);
struct VipFees {
    cutoff: u64,
    rates: [f64; 4],
    frac: f64,
}
struct MmFees {
    cutoff: f64,
    add: f64,
}
struct Tiers {
    vip: Vec<VipFees>,
    mm: Vec<MmFees>,
}
struct Discount {
    boms: f64,
    discount: f64,
}
pub struct FeeSchedule {
    rates: [f64; 4],
    tiers: Tiers,
    referral_discount: f64,
    referrer_keep: f64,
    destination: User,
    extra: L1Map<User, f64>,
    stake: Vec<Discount>,
    double: bool,
}
pub struct Referrer {
    code: String,
    left: u64,
    users: L1Map<User, chrono::NaiveDateTime>,
    period: u64,
    quota: u64,
}
pub type Rows = VecDeque<(User, Referrer)>;
#[no_mangle]
pub static SCHEDULE: unsafe fn(*mut FeeSchedule) = std::ptr::drop_in_place::<FeeSchedule>;
#[no_mangle]
pub static REFERRERS: unsafe fn(*mut Rows) = std::ptr::drop_in_place::<Rows>;
#[inline(never)]
pub fn map_sum(m: BTreeMap<User, f64>) -> f64 {
    m.into_iter().fold(0., |a, (_, v)| a + v)
}
#[inline(never)]
pub fn latest(m: BTreeMap<User, chrono::NaiveDateTime>) -> Option<chrono::NaiveDateTime> {
    m.into_values().max()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn observed_release_layout() {
        assert_eq!(size_of::<VipFees>(), 48);
        assert_eq!(size_of::<MmFees>(), 16);
        assert_eq!(size_of::<Discount>(), 16);
        assert_eq!(size_of::<(User, f64)>(), 32);
        assert_eq!(offset_of!(FeeSchedule, tiers) + offset_of!(Tiers, vip), 0);
        assert_eq!(offset_of!(FeeSchedule, tiers) + offset_of!(Tiers, mm), 24);
        assert_eq!(offset_of!(FeeSchedule, extra), 72);
        assert_eq!(offset_of!(FeeSchedule, stake), 48);
    }

    #[test]
    fn both_map_variants() {
        for count in [0, 1, 64, 65] {
            let items: Vec<_> = (0..count).map(|x| ([x; 20], x as f64)).collect();
            for store in [
                Store::Small(items.iter().copied().collect()),
                Store::Large(items.iter().copied().collect()),
            ] {
                let mut vip = Vec::new();
                let mut mm = Vec::new();
                let mut stake = Vec::new();
                for _ in 0..count {
                    vip.push(VipFees {
                        cutoff: 0,
                        rates: [0.; 4],
                        frac: 0.,
                    });
                    mm.push(MmFees {
                        cutoff: 0.,
                        add: 0.,
                    });
                    stake.push(Discount {
                        boms: 0.,
                        discount: 0.,
                    });
                }
                let schedule = FeeSchedule {
                    rates: [0.; 4],
                    tiers: Tiers { vip, mm },
                    referral_discount: 0.,
                    referrer_keep: 0.,
                    destination: [0; 20],
                    extra: L1Map(store),
                    stake,
                    double: false,
                };
                drop(std::hint::black_box(schedule));
            }
        }
    }

    #[test]
    fn wrapped_referrers() {
        assert_eq!(size_of::<(User, Referrer)>(), 104);
        let make = |i: u8| {
            (
                [i; 20],
                Referrer {
                    code: i.to_string(),
                    left: 0,
                    period: 0,
                    quota: 0,
                    users: L1Map(if i % 2 == 0 {
                        Store::Small(VecDeque::from([([i; 20], chrono::NaiveDateTime::MIN)]))
                    } else {
                        Store::Large(BTreeMap::from([([i; 20], chrono::NaiveDateTime::MAX)]))
                    }),
                },
            )
        };
        let mut rows = Rows::with_capacity(8);
        assert_eq!(rows.capacity(), 8);
        for i in 0..8 {
            rows.push_back(make(i));
        }
        for i in 8..11 {
            rows.pop_front();
            rows.push_back(make(i));
        }
        let (a, b) = rows.as_slices();
        assert_eq!((a.len(), b.len()), (5, 3));
        drop(std::hint::black_box(rows));
    }
}
