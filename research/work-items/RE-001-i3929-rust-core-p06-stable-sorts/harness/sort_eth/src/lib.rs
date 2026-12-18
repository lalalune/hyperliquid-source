//! Map rows keyed by a settlement-chain event id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventKind { A, B, C, D, E, F }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventId { pub block: u64, pub tx: u64, pub kind: EventKind, pub index: u64, pub hash: [u8; 32] }
#[inline(never)]
pub fn rows(v: Vec<(EventId, [u64; 9])>) -> std::collections::BTreeMap<EventId, [u64; 9]> { v.into_iter().collect() }
/// Unrelated instances that only change how rustc splits the crate into codegen units.
#[cfg(companion = "few")]
#[inline(never)]
pub fn companion(a: &mut Vec<(u64, u32)>, b: &mut Vec<[u64; 12]>) { a.sort(); b.sort() }
#[cfg(companion = "many")]
#[inline(never)]
pub fn companion() {
    fn one<const N: usize>() { let mut v: Vec<[u64; N]> = std::hint::black_box(Vec::new()); v.sort(); std::hint::black_box(v); }
    one::<1>(); one::<2>(); one::<3>(); one::<4>(); one::<5>(); one::<6>(); one::<7>(); one::<8>(); one::<9>(); one::<10>();
    one::<11>(); one::<12>(); one::<13>(); one::<14>(); one::<15>(); one::<16>(); one::<17>(); one::<18>(); one::<19>(); one::<20>();
}
