//! One value for each of the two sides.
use serde::Serialize;
#[derive(Serialize)]
pub struct SideMap<T>(pub [T; 2]);
#[derive(Serialize)]
pub struct UnvalidatedString(pub String);
/// A name and a description, written as a tuple of two texts.
#[derive(Serialize)]
pub struct NameAndDescription(pub UnvalidatedString, pub UnvalidatedString);

/// Weight of this module (build device): it keeps the side map in a codegen unit of its own.
macro_rules! weight { ($n:ident $($k:literal)*) => { $( std::hint::black_box($n ^ $k); std::hint::black_box($n + $k); std::hint::black_box($n * $k); std::hint::black_box($n | $k); )* } }
macro_rules! ten { ($m:ident $n:ident) => { $m!($n 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50); } }
#[inline(never)]
pub fn heavy(n: usize) {
    #[cfg(s1)] { ten!(weight n); ten!(weight n); ten!(weight n); ten!(weight n); ten!(weight n); }
    std::hint::black_box(n);
}
#[cfg(p0)] #[derive(Serialize)] pub struct Pair { a: SideMap<String>, b: SideMap<UnvalidatedString>, c: String }
