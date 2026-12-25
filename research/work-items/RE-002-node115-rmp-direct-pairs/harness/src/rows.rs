//! One saved field per map.
pub mod a0 {
    #![allow(unused_imports)]
    use crate::vals::{k::*, w::*}; use crate::maps::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<K16, W4> }
}
pub mod a1 {
    #![allow(unused_imports)]
    use crate::vals::{k::*, w::*}; use crate::maps::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<K8, K8> }
}
pub mod a2 {
    #![allow(unused_imports)]
    use crate::vals::{k::*, w::*}; use crate::maps::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<u64, S18> }
}
pub mod a3 {
    #![allow(unused_imports)]
    use crate::vals::{k::*, w::*}; use crate::maps::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<K16, Vec<W4>> }
}
pub mod a4 {
    #![allow(unused_imports)]
    use crate::vals::{k::*, w::*}; use crate::maps::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<K16, K16> }
}
pub mod a5 {
    #![allow(unused_imports)]
    use crate::vals::{k::*, w::*}; use crate::maps::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: IxSeq<K32, String> }
}
pub mod a6 {
    #![allow(unused_imports)]
    use crate::vals::{k::*, w::*}; use crate::maps::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<Bs, u64> }
}
pub mod a7 {
    #![allow(unused_imports)]
    use crate::vals::{k::*, w::*}; use crate::maps::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub x: L1Map<Addr, W10> }
}
pub mod flat0 {
    #![allow(unused_imports)]
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s37x8: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    #![allow(unused_imports)]
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s37x8: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    #![allow(unused_imports)]
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s37x8: u64 }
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
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
