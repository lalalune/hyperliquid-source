//! Stand-in model of the closure node 115 passes to Vec<book event>::retain_mut (0x22f22a0, 454 B).
//!
//! Observed in the target: events are 0x2c8 bytes; variants 1 and 6 are rewritten, all others kept.
//! Variant 6: if the payload byte at +0x29a differs from a captured byte, a converter (0x29ae560)
//! may return a replacement payload (0x2b8 B), which overwrites the old one after its drop (0x23023a0);
//! then two ids at +0x100 and +0x228 equal to an old id are set to a new id.
//! Variant 1: two record forms (X at +0x10 or +0x8); when X.id equals the old id, X is replaced by a
//! clone of a template (0x23211e0, drop 0x230af10) keeping its f64 at +0x68 plus a captured delta, and
//! the record is kept unless a captured count is non-zero and its flag byte equals 1.
//! Type and field names here are invented; only layouts, captures and control flow are taken from #115.
//! conv, the padding fields and the extra users in main are build devices, not claims about the node.

use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Oid(pub u64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Flag { A, B, C }

#[repr(C)]
pub struct X { pub s: String, pub t: String, pub u: String, pub m: BTreeMap<u64, u64>, pub pad: u64, pub px: f64, pub id: Oid, pub v: Vec<u64>, pub w: [u64; 3] }

#[repr(C)]
pub struct SA { pub x: X, pub pad: [u64; 11], pub flag: Flag }
#[repr(C)]
pub struct SB { pub x: X, pub pad: [u8; 0x79], pub flag: Flag }

impl Clone for X {
    #[inline(never)]
    fn clone(&self) -> X {
        X { s: self.s.clone(), t: self.t.clone(), u: self.u.clone(), m: self.m.clone(), pad: self.pad, px: self.px, id: self.id, v: self.v.clone(), w: self.w }
    }
}

pub enum W { A(SA), B(SB), C, D }

impl W {
    fn flag(&self) -> Flag { match self { W::A(a) => a.flag, W::B(b) => b.flag, _ => Flag::A } }
}

pub enum K { K0(u64), K1(u64) }

#[repr(C)]
pub struct S { pub k: K, pub pad: [u64; 3], pub v: Option<Vec<[u8; 32]>> }

#[repr(C)]
pub struct P { pub k: K, pub pad0: [u64; 5], pub o1: Option<S>, pub pad1: [u64; 9], pub o2: Option<Vec<[u8; 32]>>, pub pad2: [u64; 4], pub a: Oid, pub pad5: [u64; 12], pub o3: Option<S>, pub pad6: [u64; 9], pub o4: Option<Vec<[u8; 32]>>, pub pad7: [u64; 4], pub b: Oid, pub pad3: [u8; 0x6a], pub c: u8, pub pad4: [u8; 0x25] }

#[repr(C)]
pub struct QA { pub s: String, pub a: [u64; 0x55] }

fn remap(v: &mut Oid, old: &Oid, new: &Oid) {
    if *v == *old { *v = *new; }
}

pub enum Q { Qa(QA), Qb(QA) }

pub enum Ev { E0, E1(W), E2(u64), E3(u64), E4(u64), E5(u64), E6(P), E7(Q), E8 }

#[inline(never)]
pub fn conv(p: &P, c1: &Vec<u64>, c2: &u64) -> Option<P> {
    if c1.len() as u64 == *c2 { return None; }
    Some(P { k: K::K1(*c2), pad0: [c1[0]; 5], o1: None, pad1: [0; 9], o2: Some(vec![[p.c; 32]]), pad2: p.pad2, a: p.a, pad5: p.pad5, o3: None, pad6: p.pad6, o4: None, pad7: p.pad7, b: p.b, pad3: p.pad3, c: p.c, pad4: p.pad4 })
}

#[inline(never)]
pub fn rewrite(evs: &mut Vec<Ev>, c0: &u8, c1: &Vec<u64>, c2: &u64, c3: &Oid, c4: &Oid, c5: &X, c6: &f64, c7: &u64) {
    evs.retain_mut(|ev| match ev {
        Ev::E6(p) => {
            if p.c != *c0 {
                if let Some(n) = conv(p, c1, c2) { *p = n; }
            }
            for id in [&mut p.a, &mut p.b] {
                if *id == *c3 { *id = *c4; }
            }
            true
        }
        Ev::E1(w) => {
            let (x, flag) = match w { W::A(SA { x, flag, .. }) => (x, flag), W::B(SB { x, flag, .. }) => (x, flag), _ => return true };
            if x.id != *c3 { return true; }
            let px = x.px;
            *x = c5.clone();
            x.px = px + *c6;
            *c7 == 0 || *flag != Flag::B
        }
        Ev::E0 | Ev::E2(_) | Ev::E3(_) | Ev::E4(_) | Ev::E5(_) | Ev::E7(_) | Ev::E8 => true,
    });
}

#[inline(never)]
pub fn dup(x: &X, n: usize) -> Vec<X> { (0..n).map(|_| x.clone()).collect() }
#[inline(never)]
pub fn dup2(x: &X, y: &mut Vec<X>) { y.push(x.clone()); y.push(x.clone()); }
#[inline(never)]
pub fn set(x: &mut X, y: &X) { *x = y.clone(); }

#[inline(never)]
pub fn sink_p(v: Vec<Option<P>>, keep: usize) -> usize { let n = v.len(); drop(v); n + keep }
#[inline(never)]
pub fn swap_p(a: &mut P, b: Option<P>) { if let Some(b) = b { *a = b; } }

fn main() {
    let mut v: Vec<Ev> = black_box(Vec::new());
    let x: X = black_box(X { s: String::new(), t: String::new(), u: String::new(), m: BTreeMap::new(), pad: 0, px: 0.0, id: Oid(0), v: Vec::new(), w: [0; 3] });
    let c1: Vec<u64> = black_box(vec![1]);
    rewrite(&mut v, black_box(&1), &c1, black_box(&2), black_box(&Oid(3)), black_box(&Oid(4)), &x, black_box(&1.0), black_box(&0));
    assert_eq!(std::mem::size_of::<Ev>(), 0x2c8);
    black_box(v);
    let mut d = dup(&x, black_box(3));
    dup2(&x, &mut d);
    let mut z = x.clone();
    set(&mut z, &d[1]);
    black_box((d, z));
}
