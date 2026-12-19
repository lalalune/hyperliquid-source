pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<IxSeq<Addr, R16>>, pub u0: IxSeq<Addr, R16>, pub t1: Vec<IxSeq<K24, R16>>, pub u1: IxSeq<K24, R16>, pub t2: Vec<IxSeq<Addr, R15>>, pub u2: IxSeq<Addr, R15>, pub t3: Vec<IxSeq<Addr, R10>>, pub u3: IxSeq<Addr, R10>, pub t4: Vec<IxSeq<K24, R10>>, pub u4: IxSeq<K24, R10> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s0: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s0: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s0: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub fn ser<T: serde::Serialize>(v: &T) -> Vec<u8> { let mut s = rmp_serde::Serializer::new(Vec::new()); v.serialize(&mut s).unwrap(); s.into_inner() }
#[inline(never)] pub fn run() -> usize { let s = std::hint::black_box(st::S::default()); ser(&s).len() + flats() }
pub fn flats() -> usize { ser(&flat0::S::default()).len() + ser(&flat1::S::default()).len() + ser(&flat2::S::default()).len() }
