#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]
//! MessagePack reader of Book reached when the input holds a bin value where the struct is expected (rmp_serde 1.3.0
//! calls visit_seq with a SeqDeserializer over the bytes). Built apart from the OutcomeSpec harness: in one crate the
//! extra SideMap instances change inlining and neither reader matches. New MIT code.
use serde::Deserialize as De;
pub mod votes {
    use serde::Deserialize as De;
    /// Two values, one per side. A tuple struct: its visitor expects "tuple struct SideMap".
    #[derive(De)] pub struct SideMap<T>(pub T, pub T);
}
pub mod exch {
    use super::votes::SideMap;
    use serde::Deserialize as De;
    /// Stand-in side value: the #115 bodies do not fix it.
    #[derive(De)] pub struct LevelA { pub p: u64, pub n: String }
    /// Only the first field (a SideMap) and the field count (8) are fixed by the #115 bodies; the rest are stand-ins.
    #[derive(De)] pub struct Book { pub s: SideMap<LevelA>, pub a: String, pub b: u64, pub c: u64, pub d: u64, pub e: u64, pub f: u64, pub g: u64 }
}
#[inline(never)]
fn use_it<T: for<'a> De<'a>>(b: &[u8]) { let r: Result<T, _> = rmp_serde::from_slice(b); std::hint::black_box(r.is_ok()); }
/// The tuple and array readers pass other Expected vtables to rmp_serde invalid_length (see the OutcomeSpec harness).
pub fn exercise_all(b: &[u8]) {
    use_it::<(String, u64)>(b);
    use_it::<[u64; 3]>(b);
    use_it::<exch::Book>(b);
}
