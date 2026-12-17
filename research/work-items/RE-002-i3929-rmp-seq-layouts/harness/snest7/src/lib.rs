pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<Vec<(Addr, R29)>>, pub u0: Vec<(Addr, R29)>, pub t1: Vec<Vec<(K8, R29)>>, pub u1: Vec<(K8, R29)>, pub t2: Vec<Vec<(Text, R29)>>, pub u2: Vec<(Text, R29)>, pub t3: Vec<Vec<(Addr, R30)>>, pub u3: Vec<(Addr, R30)>, pub t4: Vec<Vec<(K8, R30)>>, pub u4: Vec<(K8, R30)>, pub t5: Vec<Vec<(Text, R30)>>, pub u5: Vec<(Text, R30)>, pub t6: Vec<std::collections::VecDeque<K8>>, pub u6: std::collections::VecDeque<K8>, pub t7: Vec<std::collections::BTreeSet<K8>>, pub u7: std::collections::BTreeSet<K8>, pub t8: Vec<Vec<K8>>, pub u8: Vec<K8>, pub t9: Vec<std::collections::VecDeque<u64>>, pub u9: std::collections::VecDeque<u64>, pub t10: Vec<std::collections::BTreeSet<u64>>, pub u10: std::collections::BTreeSet<u64>, pub t11: Vec<Vec<u64>>, pub u11: Vec<u64> }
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
