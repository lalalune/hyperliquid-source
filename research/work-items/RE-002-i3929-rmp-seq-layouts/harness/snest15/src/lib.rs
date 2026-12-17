pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<std::collections::BTreeSet<(K8, K8)>>, pub u0: std::collections::BTreeSet<(K8, K8)>, pub t1: Vec<Vec<(K8, K8)>>, pub u1: Vec<(K8, K8)>, pub t2: Vec<std::collections::VecDeque<(Addr, K8)>>, pub u2: std::collections::VecDeque<(Addr, K8)>, pub t3: Vec<std::collections::BTreeSet<(Addr, K8)>>, pub u3: std::collections::BTreeSet<(Addr, K8)>, pub t4: Vec<Vec<(Addr, K8)>>, pub u4: Vec<(Addr, K8)>, pub t5: Vec<std::collections::VecDeque<(Addr, Text)>>, pub u5: std::collections::VecDeque<(Addr, Text)>, pub t6: Vec<std::collections::BTreeSet<(Addr, Text)>>, pub u6: std::collections::BTreeSet<(Addr, Text)>, pub t7: Vec<Vec<(Addr, Text)>>, pub u7: Vec<(Addr, Text)>, pub t8: Vec<std::collections::VecDeque<(Text, Text)>>, pub u8: std::collections::VecDeque<(Text, Text)>, pub t9: Vec<std::collections::BTreeSet<(Text, Text)>>, pub u9: std::collections::BTreeSet<(Text, Text)>, pub t10: Vec<Vec<(Text, Text)>>, pub u10: Vec<(Text, Text)>, pub t11: Vec<std::collections::VecDeque<(K8, Text)>>, pub u11: std::collections::VecDeque<(K8, Text)> }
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
