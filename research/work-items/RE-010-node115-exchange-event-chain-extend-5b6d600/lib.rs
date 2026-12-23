use std::collections::BTreeMap;

#[repr(C)]
pub struct SA { pub a: String, pub x: u64, pub b: String, pub y: u64, pub c: String, pub d: String, pub z: [u64; 5] }
pub struct SC { pub s1: String, pub s2: String, pub m1: BTreeMap<u64, u64>, pub m2: BTreeMap<u64, u64> }
pub enum X { A(SA), B, C(SC), D }
const _: () = assert!(std::mem::size_of::<X>() == 0x98);
pub enum Event {
    V0([u64; 0x58]), V1([u64; 0x58]), V2(String), V3(u64), V4(Vec<u64>), V5(String), V6(u64), V7(X), V8(i64),
}
const _: () = assert!(std::mem::size_of::<Event>() == 0x2c8);

pub mod a {
    use super::*;
    #[inline(never)]
    pub fn emit(v: &mut Vec<Event>, a: Option<X>, b: Option<X>) {
        v.extend(a.into_iter().chain(b).map(Event::V7));
    }
}
pub mod r {
    #[inline(never)]
    pub fn r1(v: &mut Vec<u64>, n: usize) { v.reserve(n); }
    #[inline(never)]
    pub fn r2(v: &mut Vec<String>, n: usize) { v.reserve(n); }
    #[inline(never)]
    pub fn r3(v: &mut Vec<[u8; 3]>, n: usize) { v.reserve(n); }
    #[inline(never)]
    pub fn r4(v: &mut Vec<super::Event>, e: super::Event) { v.push(e); }
}
