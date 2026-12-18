// SPDX-License-Identifier: MIT
//! RE-004 #3908 node #115 signed credit and checked unsigned credit/debit.
use indexmap::IndexMap;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
#[derive(PartialEq, Eq, PartialOrd, Ord, Copy, Clone)]
pub struct Address([u8; 20]);
impl Hash for Address {
    #[inline(always)]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}
// Raw storage projection. Only the aggregate and cash fields participate.
#[repr(C)]
pub struct User {
    first: [u64; 4],
    aggregate: u64,
    second: [u64; 4],
    cash: i64,
    tail: [u64; 5],
}
impl Default for User {
    fn default() -> Self {
        // Empty map markers and initial date from 0x4717ee6..0x4717f3a.
        Self {
            first: [0, 8, 0, 0],
            aggregate: 0,
            second: [0, 8, 0, 0],
            cash: 0,
            tail: [0, 0, 0, 0xf6401a, 0],
        }
    }
}
#[repr(C)]
pub struct Owner {
    a: [u64; 12],
    users: IndexMap<Address, User>,
    gap: [u8; 0x110 - 0xa8],
    active: BTreeMap<Address, ()>,
    touched: BTreeMap<Address, ()>,
}
#[inline(never)]
fn create(e: indexmap::map::Entry<'_, Address, User>) -> &mut User {
    e.or_default()
}
#[cfg(not(test))]
extern "Rust" {
    fn alert(z: usize, msg: &std::panic::Location);
}
#[inline(always)]
fn checked_amount(n: u64) -> i64 {
    i64::try_from(n).unwrap()
}
#[no_mangle]
pub fn unsigned(o: &mut Owner, k: &std::cell::Cell<Address>, n: u64) {
    apply::<false>(o, k, checked_amount(n))
}
#[no_mangle]
pub fn credit(o: &mut Owner, k: &std::cell::Cell<Address>, amount: i64) {
    apply::<false>(o, k, amount)
}
#[no_mangle]
pub fn debit(o: &mut Owner, k: &std::cell::Cell<Address>, n: u64) {
    apply::<true>(o, k, checked_amount(n))
}
#[inline(always)]
fn apply<const DEBIT: bool>(o: &mut Owner, k: &std::cell::Cell<Address>, amount: i64) {
    let u = ensure(&mut o.users, k.get());
    let before = u.aggregate;
    mark(&mut o.touched, k.get());
    let old = u.cash;
    let result = if DEBIT {
        old.checked_sub(amount)
    } else {
        old.checked_add(amount)
    };
    u.cash = if let Some(sum) = result {
        sum
    } else {
        if DEBIT {
            unsafe { alert(0, std::panic::Location::caller()) }
        } else {
            unsafe { alert(0, std::panic::Location::caller()) }
        }
        if DEBIT {
            old.saturating_sub(amount)
        } else {
            old.saturating_add(amount)
        }
    };
    let after = u.aggregate;
    if before != 0 {
        if after == 0 {
            // Cell is local to this thread. The lookup only reads its key,
            // and Address::cmp cannot call back into this cell.
            remove(&mut o.active, unsafe { &*k.as_ptr() });
        }
    } else if after != 0 {
        mark(&mut o.active, k.get());
    }
}
// Additional lookup and fixed-width input keep the hasher and writer shared.
pub fn lookup(o: &Owner, k: Address) -> Option<&User> {
    o.users.get(&k)
}
use std::hash::{BuildHasher, RandomState};
pub fn hash_any(s: RandomState, key: &[u8; 8]) -> u64 {
    let mut h = s.build_hasher();
    h.write(key);
    h.finish()
}

#[inline(never)]
fn remove(set: &mut BTreeMap<Address, ()>, k: &Address) -> bool {
    set.remove(k).is_some()
}
use std::collections::btree_map::{OccupiedEntry, VacantEntry};
#[inline(never)]
fn put(v: VacantEntry<'_, Address, ()>) -> OccupiedEntry<'_, Address, ()> {
    v.insert_entry(())
}

#[inline(always)]
fn ensure(m: &mut IndexMap<Address, User>, k: Address) -> &mut User {
    create(m.entry(k))
}
fn mark(s: &mut BTreeMap<Address, ()>, k: Address) {
    if let std::collections::btree_map::Entry::Vacant(v) = s.entry(k) {
        put(v);
    }
}

#[cfg(test)]
thread_local! {static ALERTS:std::cell::Cell<u32>=const{std::cell::Cell::new(0)};}
#[cfg(test)]
unsafe fn alert(z: usize, _: &std::panic::Location) {
    assert_eq!(z, 0);
    ALERTS.set(ALERTS.get() + 1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    fn state() -> Owner {
        Owner {
            a: [0; 12],
            gap: [0; 0x68],
            users: IndexMap::new(),
            active: BTreeMap::new(),
            touched: BTreeMap::new(),
        }
    }
    fn key(n: u8) -> Cell<Address> {
        Cell::new(Address([n; 20]))
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<User>(), 120);
        assert_eq!(offset_of!(User, aggregate), 32);
        assert_eq!(offset_of!(User, cash), 72);
        assert_eq!(offset_of!(Owner, users), 96);
        assert_eq!(offset_of!(Owner, active), 272);
        assert_eq!(offset_of!(Owner, touched), 296);
    }
    #[test]
    fn zero() {
        let mut o = state();
        credit(&mut o, &key(1), 0);
        assert_eq!(o.users.len(), 1);
        assert!(o.active.is_empty());
        assert!(o.touched.contains_key(&key(1).get()));
        assert_eq!(o.users[0].cash, 0);
    }
    #[test]
    fn duplicate_keys() {
        let mut o = state();
        for n in (0..80).rev() {
            unsigned(&mut o, &key(n), n as u64);
        }
        for n in 0..80 {
            credit(&mut o, &key(n), -1);
        }
        assert_eq!(o.touched.len(), 80);
        assert_eq!(o.users.len(), 80);
        for n in 0..80 {
            assert_eq!(lookup(&o, key(n).get()).unwrap().cash, i64::from(n) - 1);
        }
    }
    #[test]
    fn same_prefix() {
        let mut o = state();
        let k = key(2);
        unsigned(&mut o, &k, 2);
        let mut a = k.get();
        a.0[19] = 3;
        k.set(a);
        credit(&mut o, &k, -9);
        assert_eq!(o.touched.len(), 2);
        assert_eq!((o.users[0].cash, o.users[1].cash), (2, -9));
    }
    #[test]
    fn active_aggregate() {
        let mut o = state();
        let k = key(3);
        o.active.insert(k.get(), ());
        o.users.insert(
            k.get(),
            User {
                aggregate: 2,
                ..User::default()
            },
        );
        credit(&mut o, &k, -30);
        unsigned(&mut o, &k, 30);
        assert!(o.active.contains_key(&k.get()));
        assert_eq!(o.users[0].aggregate, 2);
        assert_eq!(o.users[0].cash, 0);
    }
    #[test]
    fn saturation() {
        ALERTS.set(0);
        let mut o = state();
        unsigned(&mut o, &key(0), i64::MAX as u64);
        credit(&mut o, &key(1), i64::MIN);
        assert_eq!(ALERTS.get(), 0);
        unsigned(&mut o, &key(0), 1);
        credit(&mut o, &key(1), -1);
        assert_eq!((o.users[0].cash, o.users[1].cash), (i64::MAX, i64::MIN));
        assert_eq!(ALERTS.get(), 2);
        credit(&mut o, &key(0), -2);
        assert_eq!(o.users[0].cash, i64::MAX - 2);
    }
    #[test]
    fn conversion_first() {
        let mut o = state();
        for n in [1u64 << 63, u64::MAX] {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsigned(
                    &mut o,
                    &key(0),
                    n
                )))
                .is_err()
            );
            assert!(o.users.is_empty() && o.touched.is_empty());
        }
    }

    #[test]
    fn debits() {
        ALERTS.set(0);
        let mut o = state();
        let k = key(2);
        debit(&mut o, &k, i64::MAX as u64);
        assert_eq!(o.users[0].cash, -i64::MAX);
        debit(&mut o, &k, 1);
        assert_eq!(o.users[0].cash, i64::MIN);
        assert_eq!(ALERTS.get(), 0);
        debit(&mut o, &k, 1);
        assert_eq!(o.users[0].cash, i64::MIN);
        assert_eq!(ALERTS.get(), 1);
        unsigned(&mut o, &k, 1);
        assert_eq!(o.users[0].cash, i64::MIN + 1);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| debit(
                &mut o,
                &key(3),
                1u64 << 63
            )))
            .is_err()
        );
        assert_eq!(o.touched.len(), 1);
        assert_eq!(o.users.len(), 1);
    }
}
