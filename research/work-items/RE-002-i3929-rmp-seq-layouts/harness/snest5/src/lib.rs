pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<Vec<(Addr, R21)>>, pub u0: Vec<(Addr, R21)>, pub t1: Vec<Vec<(K8, R21)>>, pub u1: Vec<(K8, R21)>, pub t2: Vec<Vec<(Text, R21)>>, pub u2: Vec<(Text, R21)>, pub t3: Vec<Vec<(Addr, R22)>>, pub u3: Vec<(Addr, R22)>, pub t4: Vec<Vec<(K8, R22)>>, pub u4: Vec<(K8, R22)>, pub t5: Vec<Vec<(Text, R22)>>, pub u5: Vec<(Text, R22)>, pub t6: Vec<Vec<(Addr, R23)>>, pub u6: Vec<(Addr, R23)>, pub t7: Vec<Vec<(K8, R23)>>, pub u7: Vec<(K8, R23)>, pub t8: Vec<Vec<(Text, R23)>>, pub u8: Vec<(Text, R23)>, pub t9: Vec<Vec<(Addr, R24)>>, pub u9: Vec<(Addr, R24)>, pub t10: Vec<Vec<(K8, R24)>>, pub u10: Vec<(K8, R24)>, pub t11: Vec<Vec<(Text, R24)>>, pub u11: Vec<(Text, R24)> }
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
