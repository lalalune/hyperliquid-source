use pr_base::{Address, L1Error};
use pr_ex::Sub;
use std::hint::black_box;

#[repr(C)]
pub struct St {
    pub head: [u64; 0x670 / 8],
    pub sub: Sub,
    pub tail: [u64; 8],
}

#[derive(Clone, Copy)]
pub enum Kind { A, B, C }
#[derive(Clone, Copy)]
pub enum Side { X, Y, Z }
#[derive(Clone, Copy)]
pub enum Mode { P, Q, R, S }

#[inline(never)]
fn inner(st: &mut St, user: Address, id: u64, a: u64, b: u64, c: Option<u64>, d: u64) -> Result<u64, L1Error> {
    let v = black_box((st as *mut St, user, id, a, b, c, d));
    let v = (unsafe { (*v.0).head[1] }, v.1, v.2, v.3, v.4, v.5, v.6);
    if v.0 == 7 { return Err(black_box(L1Error::S1(String::from("x")))); }
    if v.0 == 9 { return Err(black_box(L1Error::Amt(v.2))); }
    Ok(v.3)
}

#[inline(never)]
fn apply(st: &mut St, mut user: Address, id: u64, kind: Kind, c: Option<u64>, side: Side, mode: Mode) -> Result<Option<u64>, L1Error> {
    user.0[0] ^= 1;
    black_box(&mut user);
    let v = black_box((st as *mut St, user, id, kind as u8, c, side as u8, mode as u8));
    let v = (unsafe { (*v.0).head[2] }, v.1, v.2, v.3, v.4, v.5, v.6);
    if v.3 == 7 { return Err(black_box(L1Error::F1(v.5))); }
    if v.0 == 9 { return Ok(None); }
    Ok(Some(v.2))
}

fn set(st: &mut St, user: Address, id: u64, kind: Kind) {
    if let Err(e) = apply(st, user, id, kind, None, Side::Z, Mode::S) {
        drop(e);
    }
}

#[inline(never)]
pub fn refresh(st: &mut St, user: Address, id: u64, a: u64, b: u64) {
    if let Err(e) = inner(st, user.clone(), id, a, b, None, 0) {
        drop(e);
    }
    if !st.sub.ids.contains_key(&{ id }) {
        return;
    }
    set(st, user.clone(), id, Kind::C);
    if !st.sub.check(user.clone(), id, true) {
        return;
    }
    set(st, user, id, Kind::B);
}

#[inline(never)]
pub fn users(st: &St, ids: &[u64]) -> usize {
    let mut n = 0;
    for id in ids {
        if st.sub.ids.contains_key(id) { n += 1; }
        if st.sub.ids.contains_key(&(id + 1)) { n += 2; }
        if st.sub.ids.contains_key(&(id + 2)) { n += 3; }
    }
    n
}

#[inline(never)]
pub fn other(st: &mut St, user: Address, id: u64, k: u64) -> u64 {
    let mut n = 0;
    if let Ok(v) = inner(st, user.clone(), k, id, 3, Some(k), k) { n += v; }
    if let Ok(Some(v)) = apply(st, user.clone(), k, Kind::A, Some(id), Side::X, Mode::P) { n += v; }
    if let Ok(Some(v)) = apply(st, user, id, Kind::B, Some(k), Side::Y, Mode::Q) { n += v; }
    n
}

#[inline(never)]
pub fn has2(o: &pr_ex::Other, id: u64) -> bool { o.m.contains_key(&id) }
