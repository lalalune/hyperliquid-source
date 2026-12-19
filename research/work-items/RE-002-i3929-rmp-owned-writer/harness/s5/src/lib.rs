pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct T208 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64, pub f16: u64, pub f17: u64, pub f18: u64, pub f19: u64, pub f20: u64, pub f21: u64, pub f22: u64, pub f23: u64, pub f24: u64, pub f25: u64 }
    #[derive(Serialize, Default)] pub struct T168 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64, pub f16: u64, pub f17: u64, pub f18: u64, pub f19: u64, pub f20: u64 }
    #[derive(Serialize, Default)] pub struct S { pub v0: Vec<T208>, pub w0: Vec<Vec<T208>>, pub v1: Vec<T168>, pub w1: Vec<Vec<T168>>, pub t0: Vec<IxSeq<K16, u64>>, pub u0: IxSeq<K16, u64>, pub t1: Vec<IxSeq<K16, K8>>, pub u1: IxSeq<K16, K8>, pub t2: Vec<IxSeq<Box<str>, u64>>, pub u2: IxSeq<Box<str>, u64>, pub t3: Vec<IxSeq<K16, u32>>, pub u3: IxSeq<K16, u32>, pub t4: Vec<IxSeq<Box<str>, bool>>, pub u4: IxSeq<Box<str>, bool> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s5: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s5: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s5: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub fn ser<T: serde::Serialize>(v: &T) -> Vec<u8> { let mut s = rmp_serde::Serializer::new(Vec::new()); v.serialize(&mut s).unwrap(); s.into_inner() }
#[inline(never)] pub fn run() -> usize { let s = std::hint::black_box(st::S::default()); ser(&s).len() + flats() }
pub fn flats() -> usize { ser(&flat0::S::default()).len() + ser(&flat1::S::default()).len() + ser(&flat2::S::default()).len() }
