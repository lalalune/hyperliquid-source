pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<Vec<R13>>, pub u0: Vec<R13>, pub t1: Vec<std::collections::VecDeque<R14>>, pub u1: std::collections::VecDeque<R14>, pub t2: Vec<Vec<R14>>, pub u2: Vec<R14>, pub t3: Vec<std::collections::VecDeque<R15>>, pub u3: std::collections::VecDeque<R15>, pub t4: Vec<Vec<R15>>, pub u4: Vec<R15>, pub t5: Vec<std::collections::VecDeque<R16>>, pub u5: std::collections::VecDeque<R16>, pub t6: Vec<Vec<R16>>, pub u6: Vec<R16>, pub t7: Vec<std::collections::VecDeque<R17>>, pub u7: std::collections::VecDeque<R17>, pub t8: Vec<Vec<R17>>, pub u8: Vec<R17>, pub t9: Vec<std::collections::VecDeque<R18>>, pub u9: std::collections::VecDeque<R18>, pub t10: Vec<Vec<R18>>, pub u10: Vec<R18>, pub t11: Vec<std::collections::VecDeque<R19>>, pub u11: std::collections::VecDeque<R19> }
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
