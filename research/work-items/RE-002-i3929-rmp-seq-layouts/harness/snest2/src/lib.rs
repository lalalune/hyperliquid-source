pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<Vec<(Addr, R9)>>, pub u0: Vec<(Addr, R9)>, pub t1: Vec<Vec<(K8, R9)>>, pub u1: Vec<(K8, R9)>, pub t2: Vec<Vec<(Text, R9)>>, pub u2: Vec<(Text, R9)>, pub t3: Vec<Vec<(Addr, R10)>>, pub u3: Vec<(Addr, R10)>, pub t4: Vec<Vec<(K8, R10)>>, pub u4: Vec<(K8, R10)>, pub t5: Vec<Vec<(Text, R10)>>, pub u5: Vec<(Text, R10)>, pub t6: Vec<Vec<(Addr, R11)>>, pub u6: Vec<(Addr, R11)>, pub t7: Vec<Vec<(K8, R11)>>, pub u7: Vec<(K8, R11)>, pub t8: Vec<Vec<(Text, R11)>>, pub u8: Vec<(Text, R11)>, pub t9: Vec<Vec<(Addr, R12)>>, pub u9: Vec<(Addr, R12)>, pub t10: Vec<Vec<(K8, R12)>>, pub u10: Vec<(K8, R12)>, pub t11: Vec<Vec<(Text, R12)>>, pub u11: Vec<(Text, R12)> }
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
