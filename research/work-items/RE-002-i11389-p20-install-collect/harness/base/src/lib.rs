//! Filler of a crate below the harness.
macro_rules! x8 {
    ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* };
}
/// Filler: a long body that compiles to nothing. Every codegen unit that calls it gets its own copy, so it adds weight to that
/// unit when rustc merges the smallest units.
#[inline]
pub fn weight<const N: u64>(x: u64) -> u64 {
    let mut x = x;
    x8! { x8! { x8! { x8! { x8! { x ^= N; } } } } }
    x
}
