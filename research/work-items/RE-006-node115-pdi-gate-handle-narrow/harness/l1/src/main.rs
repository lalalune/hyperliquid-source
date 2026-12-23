#![allow(dead_code)]
use pr_base::{Address, L1Error};
use std::hint::black_box;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum K { A, B, C, D }
#[repr(C)]
pub struct Info { pub pad: [u8; 0x3c], pub kind: Option<K> }
#[repr(C)]
pub struct Dex { pub a: [u64; 11], pub id: u64, pub rest: [u8; 0x510 - 0x60] }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Flags { pub f0: bool, pub f1: bool }
#[repr(C)]
pub struct St {
    pub head: [u8; 0x7b8],
    pub fl: Flags,
    pub dexes: Vec<Dex>,
    pub mid: [u8; 0x42af - 0x7d8],
    pub f2: bool,
    pub tail: [u8; 16],
}
pub enum X { A, B, C(u64), D(u64) }
#[repr(C)]
pub struct Action { pub a: [u64; 2], pub s1: String, pub s2: String, pub b: [u64; 2], pub s3: String }
pub struct Resp(pub [u64; 6]);

pub mod ext {
    use super::*;
    #[inline(never)]
    pub fn info(st: &St, mut u: Address) -> &Info { u.0[0] ^= 1; black_box((st, &mut u)); unsafe { &*(black_box(st as *const St as *const Info)) } }
    #[inline(never)]
    pub fn check(mut u: Address, st: &mut St) -> Result<(), L1Error> { u.0[0] ^= 1; black_box((&mut u, st)); if black_box(true) { Ok(()) } else { Err(L1Error::NoCh) } }
    #[inline(never)]
    pub fn dispatch(st: &mut St, u: &Address, id: u64, a: u64, b: u64, x: &X, flag: bool) { black_box((st, u, id, a, b, x, flag)); }
    #[inline(never)]
    pub fn submit(a: Action, st: &mut St) -> Result<Resp, L1Error> { black_box((a, st)); Ok(Resp(black_box([0; 6]))) }
    #[inline(never)]
    #[track_caller]
    pub fn refresh(st: &mut St, u: Address, id: u64, a: u64, b: u64) { black_box((st, u, id, a, b, std::panic::Location::caller())); }
    #[inline(never)]
    pub fn inner(st: &mut St, u: Address, id: u64, a: u64, b: u64, c: Option<u64>, d: Option<u64>) -> Result<u64, L1Error> { black_box((st, u, id, a, b, c, d)); Ok(1) }
}
use ext::*;

#[inline(never)]
fn handle(st: &mut St, user: Address, x: &X, action: Action) -> Result<Resp, L1Error> {
    let kind = info(st, user.clone()).kind;
    match kind {
        None => if st.fl.f0 { return submit(action, st); },
        Some(k) => {
            if st.fl.f1 { return submit(action, st); }
            match k {
                K::A | K::B => return submit(action, st),
                K::C => {
                    if matches!(x, X::A | X::B) { return submit(action, st); }
                    if st.f2 { return submit(action, st); }
                    return submit(action, st);
                }
                K::D => {}
            }
        }
    }
    check(user.clone(), st)?;
    let id = st.dexes.get(0).ok_or(L1Error::NoCh).unwrap().id;
    let t: Result<(), L1Error> = Ok(()); dispatch(st, &user, id, 1, 0, x, kind.is_none()); drop(t);
    let res = submit(action, st);
    if kind.is_none() {
        refresh(st, user, id, 1, 0);
    } else if let Err(e) = inner(st, user, id, 1, 0, None, None) {
        drop(e);
    }
    res
}

fn main() {
    let st: &mut St = black_box(unsafe { &mut *(8 as *mut St) });
    let r = handle(st, black_box(Address([1; 20])), black_box(&X::A), black_box(Action { a: [1, 2], s1: String::new(), s2: String::new(), b: [3, 4], s3: String::new() }));
    black_box(r);
    black_box((info as *const (), check as *const (), dispatch as *const (), submit as *const (), refresh as *const (), inner as *const ()));
}
