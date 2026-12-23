#![allow(dead_code)]
use pr_base::{Address, L1Error, balance, DexHead};
use std::hint::black_box;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Dex { pub a: [u64; 10], pub id: u64, pub rest: [u8; 0x510 - 0x58] }
pub struct Ev(pub [u64; 2], pub std::collections::BTreeMap<u64, String>);
pub struct A(pub [u8; 0x10]);
pub struct B(pub [u8; 0x10]);
pub struct Cc(pub [u8; 0x10]);
#[repr(C)]
pub struct St {
    pub head: [u8; 0x7c0],
    pub dexes: Vec<Dex>,
    pub m1: [u8; 0xb9a - 0x7d8],
    pub fb9a: bool,
    pub m2: [u8; 0x3ad8 - 0xb9b],
    pub b: B,
    pub m3: [u8; 0x3fc8 - 0x3ae8],
    pub a: A,
    pub m4: [u8; 0x4038 - 0x3fd8],
    pub c: Cc,
    pub m5: [u8; 0x4050 - 0x4048],
    pub n: u64,
    pub m6: [u8; 0x42ac - 0x4058],
    pub off: bool,
    pub tail: [u8; 3],
}
pub const SYS: Address = Address([0xfe; 20]);

pub mod ext {
    use super::*;
    #[inline(never)]
    pub fn transfer(st: &mut St, id: u64, u: &Address, f: u64, amt: u64) -> Result<(), L1Error> { black_box((st, id, u, f, amt)); if black_box(true) { Ok(()) } else { Err(L1Error::NoCh) } }
    #[inline(never)]
    pub fn f1(a: &mut A, b: &mut B, st: *mut St, ev: &mut Vec<Ev>, flag: bool) { black_box((a, b, st, ev, flag)); }
    #[inline(never)]
    pub fn f2(c: &mut Cc, x: bool, b: &mut B, st: *mut St, ev: &mut Vec<Ev>) { black_box((c, x, b, st, ev)); }
    #[inline(never)]
    pub fn emit(ev: Vec<Ev>, st: &mut St) { black_box((ev, st)); }
}
use ext::*;

#[inline(never)]
fn handle(st: &mut St, flag: bool) {
    if st.off { return; }
    if st.n != 0 {
        let v: Vec<(u64, u64)> = st.dexes.iter().map(|d| { let amt = balance(unsafe { &*(d as *const Dex as *const DexHead) }, &Address::system()).saturating_sub(1_000_000_000); (d.id, amt) }).collect();
        for (id, amt) in v {
            let r = transfer(st, id, &Address::system(), 1, amt);
            if let Err(e) = r { drop(e); }
        }
    }
    let mut ev = Vec::new();
    let p = st as *mut St;
    f1(&mut st.a, &mut st.b, p, &mut ev, flag);
    f2(&mut st.c, st.fb9a, &mut st.b, p, &mut ev);
    emit(ev, st);
}

fn main() {
    let st: &mut St = black_box(unsafe { &mut *(8 as *mut St) });
    handle(st, black_box(true));
    drop(black_box(L1Error::NoCh));
    drop(black_box(L1Error::NoCh));
    black_box((transfer as *const (), f1 as *const (), f2 as *const (), emit as *const ()));
}
