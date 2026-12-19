pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<Vec<u64>>, pub u0: Vec<u64>, pub t1: Vec<Vec<K8>>, pub u1: Vec<K8>, pub t2: Vec<IxSeq<K8, K8>>, pub u2: IxSeq<K8, K8>, pub t3: Vec<BTreeSet<K8>>, pub u3: BTreeSet<K8>, pub t4: Vec<BTreeSet<u64>>, pub u4: BTreeSet<u64> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_o0n: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_o0n: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_o0n: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub fn ser<T: serde::Serialize>(v: &T) -> Vec<u8> { let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map(); v.serialize(&mut s).unwrap(); s.into_inner() }
#[inline(never)] pub fn run() -> usize { let s = std::hint::black_box(st::S::default()); ser(&s).len() + flats() }
pub fn flats() -> usize { ser(&flat0::S::default()).len() + ser(&flat1::S::default()).len() + ser(&flat2::S::default()).len() }
