pub mod a0 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<Addr, L1Map<u64, W3>> }
}
pub mod a1 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<String, Vec<u64>> }
}
pub mod a2 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<K24, R1>, pub x: IxSeq<K24, R1> }
}
pub mod a3 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub user_to_sub_accounts: IxSeq<Addr, Vec<vals::sub::SubAccount>>, pub sub_account_to_master: IxSeq<Addr, Addr> }
}
pub mod a4 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<K24, Q1>, pub x: IxSeq<K24, Q1> }
}
pub mod a5 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<Addr, Vec<W16>> }
}
pub mod a6 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<K24, K16> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s54x7: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s54x7: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s54x7: u64 }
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
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
