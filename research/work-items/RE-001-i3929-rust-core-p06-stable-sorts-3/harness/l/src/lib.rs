//! Rows ordered by a (date-time, word) pair, sorted with the stable sort of rustc 1.95.0.

/// Date-time triple compared field by field: day, then second, then nanosecond.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime { pub day: i32, pub second: u32, pub nano: u32 }

#[inline(never)]
pub fn dates(v: &mut Vec<(DateTime, u64)>) { v.sort() }

/// Unrelated unstable sorts. They add instances to the shared pivot and small-sort modules only, which changes how
/// rustc merges the crate into four codegen units. They are a build device, not a claim about the node.
#[inline(never)]
pub fn companion() {
    fn one<const N: usize>() { let mut v: Vec<[u64; N]> = std::hint::black_box(Vec::new()); v.sort_unstable(); std::hint::black_box(v); }
    one::<1>(); one::<2>(); one::<3>(); one::<4>(); one::<5>(); one::<6>(); one::<7>(); one::<8>(); one::<9>(); one::<10>(); one::<11>(); one::<12>();
}
