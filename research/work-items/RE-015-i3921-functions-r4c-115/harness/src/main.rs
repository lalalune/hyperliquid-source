//! Row collectors of info replies, written from the observed behavior of node #115. Names are guesses.
//! Every collector has two callers in different modules, so it stays out of line. The modules `b1` to `b7` are no node code: they
//! stand for the rest of a large crate and only decide which generic functions share a codegen unit.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;

#[cfg(any(feature = "votes", feature = "vaults"))]
pub mod chain;
#[cfg(feature = "interest")]
pub mod interest;
#[cfg(feature = "states")]
pub mod states;

pub mod near {
    #[cfg(any(feature = "votes", feature = "vaults"))]
    use crate::chain::*;
    #[cfg(feature = "votes")]
    #[inline(never)]
    pub fn votes(c: &Chain, u: Address) -> Vec<VoteRow> { c.votes_of(&u) }
    #[cfg(feature = "vaults")]
    #[inline(never)]
    pub fn vaults(c: &Chain, u: Address) -> Vec<VaultRow> { c.vaults_led_by(&u) }
}
pub mod far {
    #[cfg(any(feature = "votes", feature = "vaults"))]
    use crate::chain::*;
    #[cfg(feature = "interest")]
    use crate::interest::*;
    #[cfg(feature = "votes")]
    #[inline(never)]
    pub fn votes(c: &Chain, u: Address) -> (u64, Vec<VoteRow>) { (c.pad4[0] as u64, c.votes_of(&u)) }
    #[cfg(feature = "vaults")]
    #[inline(never)]
    pub fn vaults(c: &Chain, u: Address) -> (u64, Vec<VaultRow>) { (c.pad4[0] as u64, c.vaults_led_by(&u)) }
    #[cfg(feature = "interest")]
    #[inline(never)]
    pub fn history(days: &(u64, maps::Map<Date, Day>), token: &TokenIndex, meta: &SpotMeta) -> (u64, Vec<(Date, DayOut)>) {
        (days.0, rows(&days.1, token, meta).collect())
    }
    #[cfg(feature = "states")]
    #[inline(never)]
    pub fn open(v: &(u64, maps::Map<crate::states::Action, crate::states::VoteState>)) -> (u64, Vec<crate::states::VoteOut>) {
        (v.0, crate::states::rows(&v.1).collect())
    }
}

#[cfg(feature = "b1")]
pub mod b1 {
    #[inline(never)]
    pub fn f(x: &[u64]) -> Vec<u64> { let mut v = x.to_vec(); v.sort(); v }
}
#[cfg(feature = "b2")]
pub mod b2 {
    #[inline(never)]
    pub fn f(x: &[u64]) -> std::collections::BTreeMap<u64, String> { x.iter().map(|a| (*a, format!("{a}"))).collect() }
}
#[cfg(feature = "b3")]
pub mod b3 {
    #[inline(never)]
    pub fn f(x: &[u64]) -> Vec<(u64, String)> { x.iter().filter_map(|a| if *a > 3 { Some((*a, format!("{a}"))) } else { None }).collect() }
}
#[cfg(feature = "b4")]
pub mod b4 {
    use std::collections::VecDeque;
    #[inline(never)]
    pub fn f(x: &[u64]) -> VecDeque<[u64; 5]> {
        let mut d = VecDeque::new();
        for a in x { d.push_back([*a; 5]); if a % 3 == 0 { d.pop_front(); } }
        d.make_contiguous().sort();
        d
    }
}
/// Growth with other element alignments and a variable count: keeps those arguments of the shared growth function.
#[cfg(feature = "b5")]
pub mod b5 {
    #[inline(never)]
    pub fn f(v: &mut Vec<u8>, w: &mut Vec<u32>, n: usize) { v.reserve(n); w.reserve(n); }
}
/// Vectors of other alignments in the collector's unit, as in RE-012-i3921-row-collectors-234e4a0.
#[cfg(feature = "b6")]
pub mod b6 {
    #[inline(never)]
    pub fn f(n: &[u32]) -> (Vec<u16>, Vec<String>, Vec<[u8; 20]>) {
        (n.iter().map(|x| *x as u16).collect(),
         n.iter().map(|x| { let mut s = String::with_capacity(4); s.push(*x as u8 as char); s }).collect(),
         n.iter().map(|x| [*x as u8; 20]).collect())
    }
}
/// The same behind iterators of unknown length.
#[cfg(feature = "b7")]
pub mod b7 {
    #[inline(never)]
    pub fn f(x: &[u8]) -> Vec<[u8; 20]> { x.iter().filter(|a| **a > 3).map(|a| [*a; 20]).collect() }
    #[inline(never)]
    pub fn g(x: &std::collections::BTreeMap<u32, u64>) -> Vec<u32> { x.iter().map(|a| *a.0).collect() }
}

fn main() {
    #[cfg(feature = "b6")]
    black_box(b6::f as *const ());
    #[cfg(feature = "b7")]
    { black_box(b7::f as *const ()); black_box(b7::g as *const ()); }
    #[cfg(feature = "interest")]
    { black_box(interest::history as *const ()); black_box(far::history as *const ()); black_box(interest::active_days as *const ()); }
    #[cfg(feature = "states")]
    { black_box(states::open as *const ()); black_box(far::open as *const ()); black_box(states::proposal as *const ()); black_box(states::passed as *const ()); }
    #[cfg(feature = "b5")]
    black_box(b5::f as *const ());
    #[cfg(feature = "votes")]
    { black_box(near::votes as *const ()); black_box(far::votes as *const ()); }
    #[cfg(feature = "vaults")]
    { black_box(near::vaults as *const ()); black_box(far::vaults as *const ()); }
    #[cfg(feature = "b1")]
    black_box(b1::f as *const ());
    #[cfg(feature = "b2")]
    black_box(b2::f as *const ());
    #[cfg(feature = "b3")]
    black_box(b3::f as *const ());
    #[cfg(feature = "b4")]
    black_box(b4::f as *const ());
}
