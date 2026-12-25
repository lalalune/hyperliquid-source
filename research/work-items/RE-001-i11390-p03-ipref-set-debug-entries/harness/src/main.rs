//! Compile-only harness (never run): <DebugSet>::entries over btree_set::Iter<&Ipv4Addr> in the codegen-unit
//! context of #115 0x50edbc0. The modules sm, fd and the IpFill impl only size codegen units (copied from
//! RE-001-i11390-p03-ipv4-set-debug-entries with the set element changed to &'static Ipv4Addr).
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::hint::black_box;
pub struct Cp { pub peers: BTreeSet<&'static Ipv4Addr> }
impl std::fmt::Debug for Cp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cp").field("peers", &&self.peers).finish()
    }
}
mod other {
    use super::*;
    #[inline(never)] pub fn users(s: &BTreeSet<&'static Ipv4Addr>) -> u64 { let mut n = 0u64; for a in s.iter() { n += u32::from(**a) as u64; } n }
}
pub mod sm { use super::*; #[inline(never)] pub fn g0(s: &BTreeSet<&'static Ipv4Addr>) -> Option<Ipv4Addr> { s.first().map(|a| **a) } #[inline(never)] pub fn g1(s: &BTreeSet<&'static Ipv4Addr>) -> Option<Ipv4Addr> { s.last().map(|a| **a) } #[inline(never)] pub fn g2(s: &BTreeSet<&'static Ipv4Addr>) -> Option<Ipv4Addr> { s.contains(&&Ipv4Addr::LOCALHOST).then_some(Ipv4Addr::LOCALHOST) } #[inline(never)] pub fn g3(s: &BTreeSet<&'static Ipv4Addr>) -> Option<Ipv4Addr> { s.range::<&'static Ipv4Addr, _>(&Ipv4Addr::LOCALHOST..).next().map(|a| **a) } pub fn keep() { black_box(g0 as fn(&_) -> _); black_box(g1 as fn(&_) -> _); black_box(g2 as fn(&_) -> _); black_box(g3 as fn(&_) -> _); } }
pub mod fd { use std::hint::black_box;
  #[derive(Debug)] pub struct T0(pub u8);
  #[derive(Debug)] pub struct T1(pub u16);
  #[derive(Debug)] pub struct T2(pub u32);
  #[derive(Debug)] pub struct T3(pub u64);
  #[derive(Debug)] pub struct T4(pub u8);
  #[derive(Debug)] pub struct T5(pub u16);
  #[derive(Debug)] pub struct T6(pub u32);
  #[derive(Debug)] pub struct T7(pub u64);
  pub struct L<T>(pub Vec<T>);
  impl<T: std::fmt::Debug> std::fmt::Debug for L<T> { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_list().entries(self.0.iter()).finish() } }
  pub fn keep() { black_box(<L<T0> as std::fmt::Debug>::fmt as fn(&L<T0>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result); black_box(<L<T1> as std::fmt::Debug>::fmt as fn(&L<T1>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result); black_box(<L<T2> as std::fmt::Debug>::fmt as fn(&L<T2>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result); black_box(<L<T3> as std::fmt::Debug>::fmt as fn(&L<T3>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result); black_box(<L<T4> as std::fmt::Debug>::fmt as fn(&L<T4>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result); black_box(<L<T5> as std::fmt::Debug>::fmt as fn(&L<T5>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result); black_box(<L<T6> as std::fmt::Debug>::fmt as fn(&L<T6>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result); black_box(<L<T7> as std::fmt::Debug>::fmt as fn(&L<T7>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result); }
}
pub trait IpFill { fn ipfill(&self, s: &BTreeSet<&'static Ipv4Addr>) -> u64; }
impl IpFill for Ipv4Addr { #[inline(never)] fn ipfill(&self, s: &BTreeSet<&'static Ipv4Addr>) -> u64 { let mut x = u32::from(*self) as u64; x ^= s.len() as u64; x = x.wrapping_mul(5) ^ black_box(0); x = x.wrapping_mul(6) ^ black_box(1); x = x.wrapping_mul(7) ^ black_box(2); x = x.wrapping_mul(8) ^ black_box(3); x = x.wrapping_mul(9) ^ black_box(4); x } }
fn main() {
    black_box(<Ipv4Addr as IpFill>::ipfill as fn(&_, &_) -> u64);
    fd::keep();
    sm::keep();
    let c: &Cp = unsafe { &*black_box(std::ptr::null::<Cp>()) };
    println!("{:?}", black_box(c));
    println!("{}", other::users(black_box(&c.peers)));
}
