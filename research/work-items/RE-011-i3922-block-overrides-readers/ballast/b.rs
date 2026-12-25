//! Partition ballast: large local modules, so that small dependency units merge as in a larger crate.
macro_rules! ten { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
macro_rules! step { ($a:ident $b:ident $k:literal) => { if $a & 1 == 0 { $a = ($a >> 1) ^ $b[($a & 15) as usize]; } else { $b[($a >> 60) as usize] = $a; $a = $a.rotate_left($k); } } }
macro_rules! ballast { ($($m:ident $k:literal)*) => { $(pub mod $m {
    #[inline(never)]
    pub fn mix(mut a: u64, b: &mut [u64; 16]) -> u64 {
        ten! { ten! { step! { a b $k } } }
        ten! { ten! { step! { a b $k } } }
        ten! { ten! { step! { a b $k } } }
        ten! { step! { a b $k } }
        ten! { step! { a b $k } }
        ten! { step! { a b $k } }
        ten! { step! { a b $k } }
        ten! { step! { a b $k } }
        ten! { step! { a b $k } }
        ten! { step! { a b $k } }
        ten! { step! { a b $k } }
        a
    }
})*
    pub fn all(b: &mut [u64; 16]) -> u64 { let mut a = 0; $(a ^= $m::mix(a, b);)* a }
} }
ballast! { m0 3 m1 4 m2 5 m3 6 }
