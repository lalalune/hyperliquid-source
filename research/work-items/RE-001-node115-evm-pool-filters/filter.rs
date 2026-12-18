#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use chrono::NaiveDateTime as Time;
use std::cmp::Reverse;
#[repr(C)]
// The padding and callback only model layout and out-of-line destruction.
pub struct Body<const P: usize, const Q: usize, const R: usize> {
    prefix: [u64; P],
    secondary: u128,
    rest: [u64; Q],
    key: u64,
    end: [u64; R],
    free: fn(&mut Tx),
}
pub enum Tx {
    A(Body<6, 4, 26>),
    B(Body<8, 1, 27>),
    C(Body<8, 3, 25>),
    D(Body<8, 5, 23>),
    E(Body<8, 3, 25>),
}
macro_rules! select {
    ($s:expr,$field:ident) => {
        match $s {
            Tx::A(v) => v.$field,
            Tx::B(v) => v.$field,
            Tx::C(v) => v.$field,
            Tx::D(v) => v.$field,
            Tx::E(v) => v.$field,
        }
    };
}
impl Drop for Tx {
    #[inline(never)]
    fn drop(&mut self) {
        (select!(self, free))(self)
    }
}
#[repr(C)]
pub struct Item(Time, Tx);
#[inline(never)]
fn keep(now: &Time, then: Time) -> bool {
    support::add_seconds(&then, 86400.) > *now
}
#[repr(C)]
pub struct Pool {
    rows: l1_map::L1Map<[u8; 20], Vec<Item>>,
    count: usize,
}
#[unsafe(no_mangle)]
pub fn add(pool: &mut Pool, now: &Time, owner: [u8; 20], tx: Tx, trim: bool) -> bool {
    if trim {
        let mut n = 0usize;
        pool.rows
            .entry(owner)
            .or_insert_with(Vec::new)
            .retain_mut(|item| {
                let ok = keep(now, item.0);
                if !ok {
                    n = n.saturating_add(1)
                }
                ok
            });
        pool.count = pool.count.saturating_sub(n);
    }
    let items = pool.rows.entry(owner).or_insert_with(Vec::new);
    items.push(Item(*now, tx));
    pool.count = pool.count.saturating_add(1);
    if trim {
        let prev = items.len();
        items.sort_by_key(|i| (select!(&i.1, key), Reverse(select!(&i.1, secondary))));
        items.dedup_by_key(|i| select!(&i.1, key));
        while items.len() > 8 {
            items.pop();
        }
        let removed = prev.saturating_sub(items.len());
        pool.count = pool.count.saturating_sub(removed);
    }
    pool.count >= 10000
}
const _: () = {
    assert!(size_of::<Item>() == 352);
    assert!(std::mem::offset_of!(Item, 1) == 16);
    assert!(size_of::<Time>() == 12);
    assert!(size_of::<Pool>() == 40);
};
