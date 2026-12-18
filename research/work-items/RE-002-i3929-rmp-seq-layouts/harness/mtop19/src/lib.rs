pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: L1Map<u64, R5>, pub t1: L1Map<u64, R6>, pub t2: L1Map<u64, R8>, pub t3: L1Map<u64, R9>, pub t4: L1Map<u64, Text>, pub t5: L1Map<u64, Vec<Addr>>, pub t6: L1Map<u64, Vec<K8>>, pub t7: L1Map<u64, Vec<R2>>, pub t8: L1Map<u64, std::collections::BTreeSet<Addr>>, pub t9: L1Map<u64, std::collections::BTreeSet<K8>>, pub t10: L1Map<u64, std::collections::VecDeque<K8>>, pub t11: L1Map<u64, u64> }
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
