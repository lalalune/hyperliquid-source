pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<Vec<(Addr, R1)>>, pub u0: Vec<(Addr, R1)>, pub t1: Vec<Vec<(K8, R1)>>, pub u1: Vec<(K8, R1)>, pub t2: Vec<Vec<(Text, R1)>>, pub u2: Vec<(Text, R1)>, pub t3: Vec<Vec<(Addr, R2)>>, pub u3: Vec<(Addr, R2)>, pub t4: Vec<Vec<(K8, R2)>>, pub u4: Vec<(K8, R2)>, pub t5: Vec<Vec<(Text, R2)>>, pub u5: Vec<(Text, R2)>, pub t6: Vec<Vec<(Addr, R3)>>, pub u6: Vec<(Addr, R3)>, pub t7: Vec<Vec<(K8, R3)>>, pub u7: Vec<(K8, R3)>, pub t8: Vec<Vec<(Text, R3)>>, pub u8: Vec<(Text, R3)>, pub t9: Vec<Vec<(Addr, R4)>>, pub u9: Vec<(Addr, R4)>, pub t10: Vec<Vec<(K8, R4)>>, pub u10: Vec<(K8, R4)>, pub t11: Vec<Vec<(Text, R4)>>, pub u11: Vec<(Text, R4)> }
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
