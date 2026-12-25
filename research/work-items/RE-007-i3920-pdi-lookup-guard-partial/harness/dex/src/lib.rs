#![allow(dead_code)]
//! Stand-in model of node #115 0x2a890d0 (exchange): Option<u64> guard, query lookup, Big checks, hand-off to g.
use i890_base::L1Map;
use i890_ex::{Row2, Sub};
use std::hint::black_box;

#[repr(C)]
pub struct St {
    pub h0: [u64; 12],
    pub time: Time,
    pub pad: [u64; 2],
    pub f80: [u64; 4],
    pub head: [u64; (0x670 - 0xa0) / 8],
    pub sub: Sub,
    pub tail: [u64; 8],
}

#[derive(Clone, Copy)]
pub enum Side { X, Y, Z, W }
#[derive(Clone, Copy)]
pub enum Mode { P, Q, R, S }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Addr(pub [u8; 20]);
#[derive(Clone, Copy, Debug)]
pub enum Code { A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q }
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum T { A, B }
#[repr(C)]
pub struct Big { pub t: T, pub head: [u64; 21], pub map: L1Map<u64, [u64; 4]>, pub tail: [u64; 7], pub x: u64, pub flag: bool }

#[derive(Clone, Copy)]
#[repr(C, packed(4))]
pub struct Time(pub u64, pub u32);
#[repr(u64)]
pub enum E { A(u64) = 0, B(u64) = 1, C(u64) = 2, D = 3 }
pub struct Q<'a> { pub id: u64, pub e: E, pub o: Option<u64>, pub a: &'a [u64; 4], pub b: &'a L1Map<u64, Row2>, pub y: Option<&'a u64>, pub time: Time, pub user: Addr }
pub struct Ctx<'a> { pub st: &'a mut St, pub user: Addr }

#[inline(never)]
fn lookup2(s: &Sub, q: &Q) -> Result<Option<Big>, Code> {
    let v = black_box((s, q));
    if v.1.id == 3 { return Err(Code::B); }
    if v.1.id == 4 { return Ok(None); }
    Ok(Some(black_box(unsafe { std::mem::zeroed::<Big>() })))
}

#[inline(never)]
fn g(st: &mut St, user: Addr, id: u64, side: Side, big: Big, mode: Mode) {
    let v = black_box((st as *mut St, user, id, side as u8, big, mode as u8));
    if v.2 == 4 { panic!("g"); }
}

impl<'a> Ctx<'a> {
    #[inline(never)]
    pub fn f(&mut self, id: u64, o: Option<u64>) -> Result<(), Code> {
        if o == Some(0) { return Ok(()); }
        let st = &mut *self.st;
        let Some(big) = lookup2(&st.sub, &Q { user: self.user, time: st.time, id, e: E::D, o, a: &st.f80, b: &st.sub.ids, y: None })? else { return Ok(()) };
        let big = big;
        if !o.map_or(true, |v| v == big.x) || big.flag { return Err(Code::M); }
        g(st, self.user, id, Side::W, big, Mode::P);
        Ok(())
    }
}

#[inline(never)]
pub fn collect_map(m: std::collections::BTreeMap<u64, [u64; 4]>) -> Vec<(u64, [u64; 4])> { m.into_iter().collect() }

#[inline(never)]
pub fn hand_over(st: &mut St, user: Addr, id: u64, side: Side, big: Big, mode: Mode) { g(st, user, id, side, big, mode) }
