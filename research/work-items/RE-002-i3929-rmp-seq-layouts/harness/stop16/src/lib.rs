pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: std::collections::BTreeSet<(K8, Text)>, pub t1: Vec<(K8, Text)>, pub t2: std::collections::VecDeque<(K8, K8, K8)>, pub t3: std::collections::BTreeSet<(K8, K8, K8)>, pub t4: Vec<(K8, K8, K8)>, pub t5: std::collections::VecDeque<(Addr, Addr)>, pub t6: std::collections::BTreeSet<(Addr, Addr)>, pub t7: Vec<(Addr, Addr)>, pub t8: std::collections::VecDeque<(Text, K8)>, pub t9: std::collections::BTreeSet<(Text, K8)>, pub t10: Vec<(Text, K8)> }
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
