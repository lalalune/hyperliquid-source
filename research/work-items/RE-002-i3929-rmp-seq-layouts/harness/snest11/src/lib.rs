pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<std::collections::VecDeque<R9>>, pub u0: std::collections::VecDeque<R9>, pub t1: Vec<std::collections::BTreeSet<R9>>, pub u1: std::collections::BTreeSet<R9>, pub t2: Vec<Vec<R9>>, pub u2: Vec<R9>, pub t3: Vec<std::collections::VecDeque<R10>>, pub u3: std::collections::VecDeque<R10>, pub t4: Vec<std::collections::BTreeSet<R10>>, pub u4: std::collections::BTreeSet<R10>, pub t5: Vec<Vec<R10>>, pub u5: Vec<R10>, pub t6: Vec<std::collections::VecDeque<R11>>, pub u6: std::collections::VecDeque<R11>, pub t7: Vec<std::collections::BTreeSet<R11>>, pub u7: std::collections::BTreeSet<R11>, pub t8: Vec<Vec<R11>>, pub u8: Vec<R11>, pub t9: Vec<std::collections::VecDeque<R12>>, pub u9: std::collections::VecDeque<R12>, pub t10: Vec<Vec<R12>>, pub u10: Vec<R12>, pub t11: Vec<std::collections::VecDeque<R13>>, pub u11: std::collections::VecDeque<R13> }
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
