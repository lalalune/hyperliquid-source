pub mod a0 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<K16, K32>, pub x: IxSeq<K16, K32> }
}
pub mod a1 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<String, R2>, pub x: IxSeq<String, R2> }
}
pub mod a2 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<String, Text> }
}
pub mod a3 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<K32, K16> }
}
pub mod a4 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<String, K16>, pub x: IxSeq<String, K16> }
}
pub mod a5 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<u64, K16> }
}
pub mod a6 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<Addr, crate::flat0::S>, pub x: IxSeq<Addr, crate::flat0::S> }
}
pub mod a7 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub m: L1Map<K24, Addr>, pub x: IxSeq<K24, Addr> }
}
pub mod a8 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<u64, W2> }
}
pub mod a9 {
    use vals::{k::*, v::*, w::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<u64, K24> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s30x4: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s30x4: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s30x4: u64 }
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
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
