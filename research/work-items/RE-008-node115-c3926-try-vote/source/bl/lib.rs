//! Stand-ins for the crates below the consensus state. MIT. Names are descriptive.
/// Code that only fills a codegen unit: 60 tests of one bit each.
#[macro_export]
macro_rules! weigh {
    ($x:ident, $n:ident) => { $crate::weigh!($x, $n, 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59) };
    ($x:ident, $n:ident, $($bit:literal)*) => { $(if $x & (1 << $bit) == $n { $x = $x.rotate_left($bit + 1) ^ ($bit * 7919 + 1); })* };
}
pub mod l1_map;
pub mod types;
pub mod fifo;
/// A 20-byte address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
