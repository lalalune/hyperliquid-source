// SPDX-License-Identifier: MIT
//! Node #115, 0x4483500. Offline projection of the indexed quantity update.
//! Only the update and its single-word hash are compared. Keys and values
//! are in-memory layouts, never data decoded from a captured runtime.
use indexmap::IndexMap;
use std::{
    hash::{BuildHasher, RandomState},
    marker::PhantomData,
};
use std::{hint::black_box, num::NonZeroU32, panic::Location};
#[derive(PartialEq, Eq)]
pub struct Address([u8; 20]);
impl std::hash::Hash for Address {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}

#[repr(C)]
pub struct Row {
    multiplier: u64,
    sides: [u64; 2],
    budgets: [u64; 2],
    quantity: i64,
    divisor: NonZeroU32,
    extra: u32,
    hash: u64,
    key: usize,
}
// The rows pointer is an exclusive borrow of exactly len initialized rows
// throughout 'a. Private fields prevent replacing the allocation or length.
#[repr(C)]
pub struct User<'a> {
    capacity: usize,
    rows: *mut Row,
    len: usize,
    meta: [usize; 4],
    seeds: RandomState,
    aggregate: u64,
    _borrow: PhantomData<&'a mut [Row]>,
}
pub type Users<'a> = IndexMap<Address, User<'a>>;
#[inline(never)]
pub fn alert(kind: u32, l: &'static Location<'static>) {
    black_box((kind, l));
    #[cfg(test)]
    tests::observed(l.line());
}
#[inline(never)]
fn lookup<'a, 'r>(u: &'a mut Users<'r>, a: &Address) -> Option<&'a mut User<'r>> {
    u.get_mut(a)
}
#[inline(never)]
fn hash(state: &RandomState, key: usize) -> u64 {
    state.hash_one(key)
}
#[inline(never)]
// Boundary for the indexed search. A linear scan checks the same hash
// and key predicate on the model's valid, unique rows.
fn find(u: &User, h: u64, key: &usize) -> Option<usize> {
    black_box(u)
        .entries()
        .iter()
        .position(|r| r.hash == h && r.key == *black_box(key))
}
impl<'a> User<'a> {
    pub fn new(rows: &'a mut [Row], aggregate: u64) -> Self {
        let seeds = RandomState::new();
        for row in rows.iter_mut() {
            row.hash = hash(&seeds, row.key)
        }
        Self {
            capacity: rows.len(),
            rows: rows.as_mut_ptr(),
            len: rows.len(),
            meta: [0; 4],
            seeds,
            aggregate,
            _borrow: PhantomData,
        }
    }
    fn entries(&self) -> &[Row] {
        // SAFETY: new holds the slice borrow for the lifetime of this view.
        unsafe { std::slice::from_raw_parts(self.rows, self.len) }
    }
    fn row(&mut self, k: &usize) -> Option<&mut Row> {
        match self.len {
            0 => None,
            1 => {
                // SAFETY: the only row exists and self is exclusively borrowed.
                let r = unsafe { &mut *self.rows };
                (*k == r.key).then_some(r)
            }
            _ => {
                let h = hash(&self.seeds, *k);
                let j = find(self, h, k)?;
                let ptr = self.rows;
                // Preserve the native bounds panic before the base test.
                // Even an empty Rust slice has a non-null base in this model.
                let _ = self.entries()[j];
                if ptr.is_null() {
                    return None;
                }
                // SAFETY: j was checked against this same allocation and
                // the shared borrow ended before taking an exclusive one.
                Some(unsafe { &mut *ptr.add(j) })
            }
        }
    }
}
fn bounded(a: u64, b: u64) -> Option<u64> {
    let (v, bad) = a.overflowing_mul(b);
    if bad | (v > i64::MAX as u64 - 1) {
        None
    } else {
        Some(v)
    }
}
fn double(a: u64) -> u64 {
    a.checked_mul(2).unwrap_or_else(|| {
        qtys::impl_sz::double_alert();
        a.saturating_mul(2)
    })
}
impl Row {
    #[inline(always)]
    fn cost(&self) -> u64 {
        let divisor = self.divisor.get() as u64;

        let i = (self.quantity > 0) as usize;
        let [b, c] = self.sides;
        let (base, other) = if self.quantity <= 0 { (c, b) } else { (b, c) };
        let budget = self.budgets[i];
        let a = self.quantity.unsigned_abs();
        let (p, overflow) = a.overflowing_mul(self.multiplier);
        let invalid = overflow | (p > i64::MAX as u64 - 1);
        let mut result = base;
        if budget != 0 && budget <= other {
            let rate = other / budget;
            if !invalid && rate != 0 {
                let (left, small) = budget.overflowing_sub(double(a));
                let (cap, low) = other.overflowing_sub(double(p));
                if !(small | low) {
                    if let Some(v) = bounded(rate, left) {
                        result = result.max(v.min(cap));
                    }
                }
            }
        }
        result / divisor
    }
}
#[path = "l1/src/qtys/mod.rs"]
mod qtys;
use qtys::impl_ntl::total_alert;
#[unsafe(no_mangle)]
pub fn update(u: &mut Users, a: &Address, key: usize, new: i64) {
    let Some(user) = lookup(u, a) else { return };
    let Some(row) = user.row(&key) else { return };
    if row.quantity == new {
        return;
    }
    let old = row.cost();
    row.quantity = new;
    let now = row.cost();
    let v = user.aggregate;
    let t = v.checked_add(now).unwrap_or_else(|| {
        total_alert();
        v.saturating_add(now)
    });
    user.aggregate = t.checked_sub(old).unwrap_or_else(|| {
        total_alert();
        t.saturating_sub(old)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        mem::{offset_of, size_of},
        panic::{AssertUnwindSafe, catch_unwind},
    };
    thread_local! {static CALLS:Cell<usize>=const{Cell::new(0)};
    static FAIL:Cell<bool>=const{Cell::new(false)};}
    pub(super) fn observed(_: u32) {
        CALLS.set(CALLS.get() + 1);
        assert!(!FAIL.get(), "simulated alert unwind");
    }
    fn row(key: usize, q: i64) -> Row {
        Row {
            multiplier: 1,
            sides: [20, 100],
            budgets: [0, 10],
            quantity: q,
            divisor: NonZeroU32::MIN,
            extra: 0,
            hash: 0,
            key,
        }
    }
    fn change(rows: &mut [Row], total: u64, key: usize, q: i64) -> (u64, usize) {
        CALLS.set(0);
        let mut m = Users::new();
        m.insert(Address([0; 20]), User::new(rows, total));
        update(&mut m, &Address([1; 20]), key, q);
        assert_eq!(m[0].aggregate, total);
        update(&mut m, &Address([0; 20]), key, q);
        (m[0].aggregate, CALLS.get())
    }
    #[test]
    fn offsets() {
        assert_eq!(size_of::<Row>(), 72);
        assert_eq!(
            [
                offset_of!(Row, sides),
                offset_of!(Row, budgets),
                offset_of!(Row, quantity),
                offset_of!(Row, divisor),
                offset_of!(Row, key)
            ],
            [8, 24, 40, 48, 64]
        );
        assert_eq!(
            [
                offset_of!(User, rows),
                offset_of!(User, len),
                offset_of!(User, seeds),
                offset_of!(User, aggregate)
            ],
            [8, 16, 56, 72]
        );
    }
    #[test]
    fn misses_and_store() {
        assert_eq!(change(&mut [], 4, 1, 2), (4, 0));
        let mut one = [row(1, 0)];
        assert_eq!(change(&mut one, 0, 2, 3), (0, 0));
        assert_eq!(change(&mut one, u64::MAX, 1, 0), (u64::MAX, 0));
        assert_eq!(change(&mut one, 130, 1, 2), (90, 0));
        assert_eq!(one[0].quantity, 2);
        let mut pair = [row(1, 1), row(1 + (1usize << 40), 0)];
        assert_eq!(change(&mut pair, 130, 3, 3), (130, 0));
        assert_eq!(change(&mut pair, 130, 1 + (1usize << 40), 2), (90, 0));
        assert_eq!((pair[0].quantity, pair[1].quantity), (1, 2));
    }
    #[test]
    fn add_before_subtraction() {
        assert_eq!(
            change(&mut [row(1, 0)], u64::MAX - 59, 1, 2),
            (u64::MAX - 100, 1)
        );
        assert_eq!(
            change(&mut [row(1, 0)], u64::MAX - 60, 1, 2),
            (u64::MAX - 100, 0)
        );
        assert_eq!(change(&mut [row(1, 0)], 39, 1, 2), (0, 1));
        assert_eq!(change(&mut [row(1, 0)], 40, 1, 2), (0, 0));
    }
    #[test]
    fn minimum_signed_continuation() {
        let mut r = row(1, i64::MIN);
        r.sides = [u64::MAX, 22];
        r.budgets = [u64::MAX, 0];
        assert_eq!(
            change(std::slice::from_mut(&mut r), 23, 1, 1),
            (u64::MAX - 22, 1)
        );
        r.multiplier = 0;
        r.quantity = i64::MIN;
        assert_eq!(
            change(std::slice::from_mut(&mut r), 23, 1, 1),
            (u64::MAX - 22, 2)
        );
        r.quantity = i64::MIN;
        r.budgets[0] = 0;
        assert_eq!(
            change(std::slice::from_mut(&mut r), 23, 1, 1),
            (u64::MAX - 22, 1)
        );
    }
    #[test]
    fn stores_before_unwind() {
        for (old, new, total, at_stop) in [
            (i64::MIN, 1, 42, i64::MIN),
            (1, i64::MIN, 42, i64::MIN),
            (0, 2, u64::MAX, 2),
            (0, 2, 0, 2),
        ] {
            let mut r = row(1, old);
            r.multiplier = 0;
            r.budgets[0] = 10;
            let mut users = Users::new();
            users.insert(
                Address([0; 20]),
                User::new(std::slice::from_mut(&mut r), total),
            );
            FAIL.set(true);
            let stop = catch_unwind(AssertUnwindSafe(|| {
                update(&mut users, &Address([0; 20]), 1, new)
            }));
            FAIL.set(false);
            assert!(stop.is_err());
            assert_eq!(users[0].aggregate, total);
            assert_eq!(users[0].entries()[0].quantity, at_stop);
        }
    }
    #[test]
    fn full_width_guards() {
        let mut r = row(1, 1);
        r.divisor = NonZeroU32::new(3).unwrap();
        r.sides = [6, u64::MAX];
        r.budgets[1] = u64::MAX;
        r.multiplier = i64::MAX as u64 - 1;
        assert_eq!(r.cost(), 2);
        r.budgets[1] = 4;
        assert_eq!(r.cost(), 2);
        r.multiplier = 1;
        assert_eq!(r.cost(), (u64::MAX / 4 * 2) / 3);
        r.multiplier = i64::MAX as u64;
        assert_eq!(r.cost(), 2);
        r.quantity = 2;
        r.multiplier = 1 << 63;
        r.budgets[1] = 8;
        assert_eq!(r.cost(), 2);
        r.quantity = 1;
        r.multiplier = 45;
        r.sides = [6, 100];
        assert_eq!(r.cost(), 3);
        r.multiplier = 51;
        assert_eq!(r.cost(), 2);
        r.multiplier = 1;
        for b in [0, 1, 2, 101] {
            r.budgets[1] = b;
            assert_eq!(r.cost(), 2)
        }
    }
}
