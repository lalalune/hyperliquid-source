//! Rows of 88 bytes ordered by a string, then the word at 0x20. The Cell stands for an unidentified field without Freeze.
pub struct Row { pub name: String, pub other: u64, pub rank: u64, pub rest: (std::cell::Cell<u64>, [u64; 5]) }
#[inline(never)]
pub fn rows(v: &mut Vec<Row>) { v.sort_by(|a, b| a.name.cmp(&b.name).then(a.rank.cmp(&b.rank))) }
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
