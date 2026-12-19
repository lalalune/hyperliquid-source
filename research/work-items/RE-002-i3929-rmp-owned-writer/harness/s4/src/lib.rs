pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<VecDeque<u64>>, pub u0: VecDeque<u64>, pub t1: Vec<VecDeque<K8>>, pub u1: VecDeque<K8>, pub t2: Vec<VecDeque<R4>>, pub u2: VecDeque<R4>, pub t3: Vec<VecDeque<K32>>, pub u3: VecDeque<K32>, pub t4: Vec<VecDeque<(u64, u64, u64, u64)>>, pub u4: VecDeque<(u64, u64, u64, u64)>, pub t5: Vec<BTreeSet<u8>>, pub u5: BTreeSet<u8>, pub t6: Vec<BTreeSet<u16>>, pub u6: BTreeSet<u16>, pub t7: Vec<BTreeSet<u32>>, pub u7: BTreeSet<u32>, pub t8: Vec<BTreeSet<bool>>, pub u8: BTreeSet<bool>, pub t9: Vec<BTreeSet<(u32, u64)>>, pub u9: BTreeSet<(u32, u64)>, pub t10: Vec<BTreeSet<K16>>, pub u10: BTreeSet<K16>, pub t11: Vec<BTreeSet<Addr>>, pub u11: BTreeSet<Addr> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s4: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s4: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s4: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub fn ser<T: serde::Serialize>(v: &T) -> Vec<u8> { let mut s = rmp_serde::Serializer::new(Vec::new()); v.serialize(&mut s).unwrap(); s.into_inner() }
#[inline(never)] pub fn run() -> usize { let s = std::hint::black_box(st::S::default()); ser(&s).len() + flats() }
pub fn flats() -> usize { ser(&flat0::S::default()).len() + ser(&flat1::S::default()).len() + ser(&flat2::S::default()).len() }
