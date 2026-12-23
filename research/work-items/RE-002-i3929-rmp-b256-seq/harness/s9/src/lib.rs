pub mod a0 {
    use alloy_primitives::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub q: Vec<B256> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a1 {
    use alloy_primitives::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub q: Vec<Address> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a2 {
    use alloy_primitives::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub q: std::collections::BTreeSet<B256> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a3 {
    use alloy_primitives::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub q: Vec<(B256, B256)> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s9: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s9: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s9: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod o0 {
    use alloy_primitives::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub q: Vec<B256> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub fn ser<T: serde::Serialize>(v: &T) -> Vec<u8> { let mut s = rmp_serde::Serializer::new(Vec::new()); v.serialize(&mut s).unwrap(); s.into_inner() }
#[inline(never)] pub fn run() -> usize {
    let mut n = 0;
    n += ser(&std::hint::black_box(o0::S::default())).len();
    n += ser(&std::hint::black_box(o0::T::default())).len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a0::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a1::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a2::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a2::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a3::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a3::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n += ser(&std::hint::black_box(flat0::S::default())).len();
    n += ser(&std::hint::black_box(flat1::S::default())).len();
    n += ser(&std::hint::black_box(flat2::S::default())).len();
    n
}
