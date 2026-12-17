//! Rows ordered by a pair: a date-time triple and a word, a float and a 20-byte address, or a float and a wrapped word.

/// Orders finite and signed values by their IEEE 754 bit pattern.
#[derive(Clone, Copy)]
pub struct OrderedFloat(pub f64);
impl OrderedFloat {
    fn key(self) -> u64 {
        let bits = self.0.to_bits();
        if bits & (1 << 63) == 0 { bits | (1 << 63) } else { !bits }
    }
}
impl PartialEq for OrderedFloat { fn eq(&self, o: &Self) -> bool { self.key() == o.key() } }
impl Eq for OrderedFloat {}
impl PartialOrd for OrderedFloat { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for OrderedFloat { fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.key().cmp(&o.key()) } }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Index(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime { pub day: i32, pub second: u32, pub nano: u32 }
#[inline(never)]
pub fn dates(v: &mut Vec<(DateTime, u64)>) { v.sort() }
#[inline(never)]
pub fn float_addresses(v: &mut Vec<(OrderedFloat, [u8; 20])>) { v.sort() }
#[inline(never)]
pub fn float_indexes(v: &mut Vec<(OrderedFloat, Index)>) { v.sort() }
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
