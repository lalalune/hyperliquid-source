pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: L1Map<K16, K8>, pub t1: L1Map<K16, R1>, pub t2: L1Map<K16, R3>, pub t3: L1Map<K16, R4>, pub t4: L1Map<K16, R5>, pub t5: L1Map<K16, R7>, pub t6: L1Map<K16, Text>, pub t7: L1Map<K16, Vec<Addr>>, pub t8: L1Map<K16, Vec<K8>>, pub t9: L1Map<K16, Vec<R2>>, pub t10: L1Map<K16, std::collections::BTreeSet<Addr>>, pub t11: L1Map<K16, std::collections::BTreeSet<K8>> }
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
