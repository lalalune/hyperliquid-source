#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use indexmap::IndexMap;
use l1_map::L1Map;
type User = [u8; 20];
#[repr(C)]
pub struct Counts<const PREFIX: usize> {
    prefix: [u8; PREFIX],
    users: IndexMap<User, [u64; 8]>,
    gap: [u8; 0x90 - std::mem::size_of::<IndexMap<User, [u64; 8]>>()],
    pending: L1Map<User, std::collections::BTreeSet<Event>>,
    other: [u8; 0x40 - std::mem::size_of::<L1Map<User, std::collections::BTreeSet<Event>>>()],
    bucket: Bucket,
}
#[repr(C)]
pub struct Bucket {
    selected: L1Map<User, u64>,
    other: [u64; 2],
    total: u64,
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub enum Event {
    A(u64),
    B(u64),
    C(u64),
    D(u64),
    Empty,
}
#[inline(always)]
fn dec(n: &mut u64) {
    if *n != 0 {
        *n -= 1;
    }
}
#[inline(always)]
fn record<const N: usize>(c: &mut Counts<N>, user: User, code: u64, k: Event) {
    dec(&mut c.users.entry(user).or_default()[4]);
    if code == 10 {
        let b = &mut c.bucket;
        dec(&mut b.total);
        let mut entry = b.selected.entry(user);
        if let l1_map::Entry::Occupied(e) = &mut entry {
            let mut n = *e.get();
            dec(&mut n);
            if n == 0 {
                if let l1_map::Entry::Occupied(e) = entry {
                    e.remove_entry();
                }
            } else {
                *e.get_mut() = n;
            }
        }
    }
    c.pending.entry(user).or_default().insert(k);
}
#[unsafe(no_mangle)]
pub fn high_zero(c: &mut Counts<0x14d8>, user: User, id: u64, code: u64) {
    record(c, user, code, Event::A(id))
}
#[unsafe(no_mangle)]
pub fn low_one(c: &mut Counts<0x968>, user: User, id: u64, code: u64) {
    record(c, user, code, Event::B(id))
}
#[unsafe(no_mangle)]
pub fn low_zero(c: &mut Counts<0x968>, user: User, id: u64, code: u64) {
    record(c, user, code, Event::A(id))
}
#[unsafe(no_mangle)]
pub fn high_one(c: &mut Counts<0x14d8>, user: User, id: u64, code: u64) {
    record(c, user, code, Event::B(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    type Pending = L1Map<User, std::collections::BTreeSet<Event>>;

    fn empty<const N: usize>() -> Counts<N> {
        Counts {
            prefix: [0; N],
            users: IndexMap::new(),
            gap: [0; 0x90 - size_of::<IndexMap<User, [u64; 8]>>()],
            pending: Pending::default(),
            other: [0; 0x40 - size_of::<Pending>()],
            bucket: Bucket {
                selected: L1Map::default(),
                other: [0; 2],
                total: 0,
            },
        }
    }

    #[test]
    fn field_positions() {
        assert_eq!(offset_of!(Counts<0x968>, pending), 0x9f8);
        assert_eq!(offset_of!(Counts<0x14d8>, pending), 0x1568);
        assert_eq!(offset_of!(Counts<0x968>, bucket), 0xa38);
        assert_eq!(offset_of!(Counts<0x14d8>, bucket), 0x15a8);
        assert_eq!(offset_of!(Bucket, total), 0x30);
        assert_eq!(size_of::<(User, u64)>(), 32);
    }

    #[test]
    fn vacant_and_distinct_tags() {
        let mut c = empty();
        let user = [3; 20];
        low_one(&mut c, user, 0, 10);
        low_zero(&mut c, user, 0, 10);
        assert_eq!(c.users[&user], [0; 8]);
        assert!(c.bucket.selected.is_empty());
        assert_eq!(c.bucket.total, 0);
        let events = c.pending.get(&user).unwrap();
        assert!(events.contains(&Event::A(0)));
        assert!(events.contains(&Event::B(0)));
    }

    #[test]
    fn both_representations() {
        let user = [7; 20];
        for large in [false, true] {
            for (old, after) in [
                (0, None),
                (1, None),
                (2, Some(1)),
                (u64::MAX, Some(u64::MAX - 1)),
            ] {
                let mut c = empty();
                if large {
                    for k in 0..70 {
                        c.bucket.selected.insert([k; 20], 11);
                    }
                }
                c.bucket.selected.insert(user, old);
                assert_eq!(c.bucket.selected.is_large(), large);
                c.bucket.total = old;
                c.users.insert(user, [old; 8]);
                high_zero(&mut c, user, u64::MAX, 10);
                assert_eq!(c.bucket.selected.get(&user).copied(), after);
                let mut row = [old; 8];
                row[4] = old.saturating_sub(1);
                assert_eq!(c.users[&user], row);
                assert_eq!(c.bucket.total, row[4]);
                assert!(c.pending.get(&user).unwrap().contains(&Event::A(u64::MAX)));
            }
        }
    }

    #[test]
    fn unrelated_codes() {
        for code in [9, 11, 266, u64::MAX] {
            let mut c = empty();
            let user = [1; 20];
            c.bucket.total = 3;
            c.bucket.selected.insert(user, 1);
            c.users.insert(user, [1; 8]);
            high_one(&mut c, user, 42, code);
            assert_eq!(c.users[&user][4], 0);
            assert_eq!(c.bucket.total, 3);
            assert_eq!(c.bucket.selected.get(&user), Some(&1));
            assert!(c.pending.get(&user).unwrap().contains(&Event::B(42)));
        }
    }
}
