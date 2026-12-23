//! Both sides of a user's size walk (0x22f6090 / 0x50ea830).
use sw_book::both_sides;
use sw_book::Pair;
use sw_ext::{bug_log, user_sz, Side, SzMap};
use std::panic::Location;

#[repr(C)]
pub struct Din {
    pub p: [u64; 4],
    pub legs: Option<Vec<[u64; 4]>>,
    pub q: [u64; 9],
}
#[repr(u64)]
pub enum D { A(Din), B(Din), C }
#[repr(C)]
pub struct E {
    pub legs: Vec<[u64; 4]>,
    pub r: [u64; 4],
}
pub struct Walk {
    pub user: [u8; 20],
    pub diff: Option<i64>,
    pub val: u64,
    pub b: Option<u64>,
    pub cloid: Option<[u8; 16]>,
    pub e: Option<E>,
    pub d: D,
    pub c: Option<u64>,
}
const _: [(); 0x120] = [(); std::mem::size_of::<Walk>()];
const _: [(); 0xb8] = [(); std::mem::offset_of!(Walk, e)];
const _: [(); 0xf0] = [(); std::mem::offset_of!(Walk, val)];

#[inline]
fn sub_alert(a: i64, b: i64) -> i64 {
    match a.checked_sub(b) {
        Some(v) => v,
        None => {
            bug_log(0, Location::caller());
            a.saturating_sub(b)
        }
    }
}

#[inline(never)]
pub fn walks(taker: &Side, ka: &[u8; 20], kb: &[u8; 20], px: &i64, m: &SzMap, at: &u64, vals: &Vec<u64>, idx: &usize) -> Pair<Walk> {
    both_sides(|s| {
        let s = if *taker == s { Side::A } else { Side::B };
        let user = match s { Side::A => *ka, Side::B => *kb };
        let p = match s { Side::A => *px, Side::B => { let x = *px; if x == i64::MIN { i64::MAX } else { -x } } };
        let m = &*m;
        let at = *at;
        let v = user_sz(m, user, at);
        let diff = sub_alert(v, p);
        let val = vals.get(*idx).copied().unwrap_or(0);
        Walk { user, diff: Some(diff), val, b: None, cloid: None, e: None, d: D::C, c: None }
    })
}
