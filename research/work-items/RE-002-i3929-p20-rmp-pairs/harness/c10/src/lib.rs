pub mod a0 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<Addr, String>, pub x: IxSeq<Addr, String> }
}
pub mod a1 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<Addr, u64>, pub x: IxSeq<Addr, u64> }
}
pub mod a2 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<String, String>, pub x: IxSeq<String, String> }
}
pub mod a3 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<u64, String>, pub x: IxSeq<u64, String> }
}
pub mod a4 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<Addr, Addr>, pub x: IxSeq<Addr, Addr> }
}
pub mod a5 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<String, u64>, pub x: IxSeq<String, u64> }
}
pub mod a6 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<Addr, K16>, pub x: IxSeq<Addr, K16> }
}
pub mod a7 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<Addr, K24>, pub x: IxSeq<Addr, K24> }
}
pub mod a8 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<u64, u64>, pub x: IxSeq<u64, u64> }
}
pub mod a9 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<K8, K8>, pub x: IxSeq<K8, K8> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_c10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_c10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_c10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
#[inline(never)] pub fn run() -> usize {
    let mut n = 0;
    n += rmp_serde::to_vec_named(&std::hint::black_box(a0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a2::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a3::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a4::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a5::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a6::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a7::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a8::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a9::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
