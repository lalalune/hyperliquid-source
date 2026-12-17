pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<L1Map<K8, std::collections::VecDeque<K8>>>, pub u0: L1Map<K8, std::collections::VecDeque<K8>>, pub t1: Vec<L1Map<K8, u64>>, pub u1: L1Map<K8, u64>, pub t2: Vec<L1Map<Text, (K8,K8)>>, pub u2: L1Map<Text, (K8,K8)>, pub t3: Vec<L1Map<Text, (K8,K8,K8)>>, pub u3: L1Map<Text, (K8,K8,K8)>, pub t4: Vec<L1Map<Text, (K8,R2)>>, pub u4: L1Map<Text, (K8,R2)>, pub t5: Vec<L1Map<Text, (K8,Text)>>, pub u5: L1Map<Text, (K8,Text)>, pub t6: Vec<L1Map<Text, (Text,K8)>>, pub u6: L1Map<Text, (Text,K8)>, pub t7: Vec<L1Map<Text, (u64,u64)>>, pub u7: L1Map<Text, (u64,u64)>, pub t8: Vec<L1Map<Text, K32>>, pub u8: L1Map<Text, K32>, pub t9: Vec<L1Map<Text, K8>>, pub u9: L1Map<Text, K8>, pub t10: Vec<L1Map<Text, R1>>, pub u10: L1Map<Text, R1>, pub t11: Vec<L1Map<Text, R10>>, pub u11: L1Map<Text, R10> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub x0: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub x1: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub x2: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
#[inline(never)] pub fn run() -> usize { let s = std::hint::black_box(st::S::default()); rmp_serde::to_vec_named(&s).unwrap().len() + flats() }
pub fn flats() -> usize { rmp_serde::to_vec_named(&flat0::S::default()).unwrap().len() + rmp_serde::to_vec_named(&flat1::S::default()).unwrap().len() + rmp_serde::to_vec_named(&flat2::S::default()).unwrap().len() }
