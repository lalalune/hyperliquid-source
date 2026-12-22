pub mod a0 {
    use alloy_primitives::Address; use vals::k::*; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Address, u64>, pub y: IxMap<Address, u64>, pub m: L1Map<Address, u64> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a1 {
    use alloy_primitives::Address; use vals::k::*; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Address, K8> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a2 {
    use alloy_primitives::Address; use vals::k::*; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Addr, u64> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a3 {
    use alloy_primitives::Address; use vals::k::*; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Addr, K8> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a4 {
    use alloy_primitives::Address; use vals::k::*; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<u64, Address> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a5 {
    use alloy_primitives::Address; use vals::k::*; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Address, (u32, u32)> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a6 {
    use alloy_primitives::Address; use vals::k::*; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Address, i64> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a7 {
    use alloy_primitives::Address; use vals::k::*; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Address, Address>, pub y: u64 }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
#[inline(never)] pub fn run() -> usize {
    let mut n = 0;
    let mut w: Vec<u64> = std::hint::black_box(Vec::new()); w.reserve(std::hint::black_box(3)); n += w.capacity();
    let mut z: Vec<[u64; 3]> = std::hint::black_box(Vec::new()); z.reserve(std::hint::black_box(5)); n += z.capacity();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a0::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a1::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a2::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a2::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a3::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a3::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a4::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a4::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a5::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a5::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a6::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a6::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a7::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
