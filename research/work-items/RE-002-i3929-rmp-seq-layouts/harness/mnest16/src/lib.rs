pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<L1Map<u32, R2>>, pub u0: L1Map<u32, R2>, pub t1: Vec<L1Map<u32, R20>>, pub u1: L1Map<u32, R20>, pub t2: Vec<L1Map<u32, R22>>, pub u2: L1Map<u32, R22>, pub t3: Vec<L1Map<u32, R27>>, pub u3: L1Map<u32, R27>, pub t4: Vec<L1Map<u32, R3>>, pub u4: L1Map<u32, R3>, pub t5: Vec<L1Map<u32, R4>>, pub u5: L1Map<u32, R4>, pub t6: Vec<L1Map<u32, R5>>, pub u6: L1Map<u32, R5>, pub t7: Vec<L1Map<u32, R6>>, pub u7: L1Map<u32, R6>, pub t8: Vec<L1Map<u32, R8>>, pub u8: L1Map<u32, R8>, pub t9: Vec<L1Map<u32, R9>>, pub u9: L1Map<u32, R9>, pub t10: Vec<L1Map<u32, Text>>, pub u10: L1Map<u32, Text>, pub t11: Vec<L1Map<u32, Vec<Addr>>>, pub u11: L1Map<u32, Vec<Addr>> }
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
