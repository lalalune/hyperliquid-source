pub mod a0 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<u64, S22> }
}
pub mod a1 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<Text, Vec<K16>>, pub x: IxSeq<Text, Vec<K16>> }
}
pub mod a2 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<String, Vec<u64>>, pub x: IxSeq<String, Vec<u64>> }
}
pub mod a3 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<String, Addr>, pub x: IxSeq<String, Addr> }
}
pub mod a4 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<u64, u64> }
}
pub mod a5 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Text, K8> }
}
pub mod a6 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<K8, K8> }
}
pub mod a7 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<K16, K32>, pub x: IxSeq<K16, K32> }
}
pub mod a8 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub user_to_sub_accounts: IxSeq<Addr, Vec<vals::sub::SubAccount>>, pub sub_account_to_master: IxSeq<Addr, Addr> }
}
pub mod a9 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<K8, Vec<Addr>>, pub x: IxSeq<K8, Vec<Addr>> }
}
pub mod a10 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<Addr, K24>, pub x: IxSeq<Addr, K24> }
}
pub mod a11 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<String, S10> }
}
pub mod a12 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<Addr, Vec<u64>> }
}
pub mod a13 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<K24, R2> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s37x10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s37x10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s37x10: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
#[inline(never)] pub fn run() -> usize {
    let mut n = 0;
    let mut w: Vec<u64> = std::hint::black_box(Vec::new()); w.reserve(std::hint::black_box(3)); n += w.capacity();
    let mut z: Vec<[u64; 3]> = std::hint::black_box(Vec::new()); z.reserve(std::hint::black_box(5)); n += z.capacity();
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
    n += rmp_serde::to_vec_named(&std::hint::black_box(a10::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a11::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a12::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a13::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
