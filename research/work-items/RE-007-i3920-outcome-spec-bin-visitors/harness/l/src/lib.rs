#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]
//! MessagePack reader of OutcomeSpec, reached when the input holds a bin value where a struct is expected:
//! rmp_serde 1.3.0 then calls visit_seq with a SeqDeserializer over the bytes. New MIT code.
use serde::Deserialize as De;
pub mod votes {
    use serde::Deserialize as De;
    /// Two values, one per side. A tuple struct: its visitor expects "tuple struct SideMap".
    #[derive(De)] pub struct SideMap<T>(pub T, pub T);
}
pub mod exch {
    use super::votes::SideMap;
    use serde::Deserialize as De;
    #[derive(De)] pub struct OutcomeSideSpec { pub t: u64, pub n: String }
    #[derive(De)] pub struct OutcomeSpec { pub s: SideMap<OutcomeSideSpec>, pub n: String, #[serde(default)] pub d: String, #[serde(default)] pub D: Option<String>, #[serde(default)] pub f: f64 }
}
#[inline(never)]
fn use_it<T: for<'a> De<'a>>(b: &[u8]) { let r: Result<T, _> = rmp_serde::from_slice(b); std::hint::black_box(r.is_ok()); }
/// The tuple and array readers call rmp_serde's invalid_length with other Expected vtables. Without them LLVM
/// specialises invalid_length on the one &str vtable and the struct readers lose an argument.
pub fn exercise_all(b: &[u8]) {
    use_it::<(String, u64)>(b);
    use_it::<[u64; 3]>(b);
    use_it::<exch::OutcomeSpec>(b);
}
