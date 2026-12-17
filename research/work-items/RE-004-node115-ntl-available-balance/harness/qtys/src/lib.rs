#![forbid(unsafe_code)]
//! Clean-room stand-ins for the l1 quantity types reached from node 115 FDE 0x446bdd0.
use std::hint::black_box;
use std::panic::Location;

/// Out-of-line quantity alert (target Location for the Ntl Sub site: impl_ntl.rs:70:1).
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ntl(pub i64);
impl std::ops::Sub for Ntl {
    type Output = Ntl;
    fn sub(self, rhs: Ntl) -> Ntl {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Ntl(v),
            None => {
                quantity_alert(0, Location::caller());
                Ntl(self.0.saturating_sub(rhs.0))
            }
        }
    }
}
impl From<Wei> for Ntl {
    fn from(w: Wei) -> Ntl { Ntl(w.0.try_into().unwrap()) }
}
pub struct Cfg { pub pad: [u64; 15] }
pub struct Pair { pub a: Ntl, pub b: Wei, pub c: u64, pub d: u64 }
#[inline(never)]
pub fn margin<S>(cfg: &Cfg, k: u64, n: u32, flag: bool, x: &[u64; 4], st: &S) -> Pair {
    black_box((cfg, k, n, flag, x, st));
    black_box(Pair { a: Ntl(0), b: Wei(0), c: 0, d: 0 })
}
#[inline(never)]
pub fn is_special(a: &[u8; 20]) -> bool { black_box(a); black_box(false) }
