pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<Vec<R19>>, pub u0: Vec<R19>, pub t1: Vec<std::collections::VecDeque<R20>>, pub u1: std::collections::VecDeque<R20>, pub t2: Vec<Vec<R20>>, pub u2: Vec<R20>, pub t3: Vec<std::collections::VecDeque<R21>>, pub u3: std::collections::VecDeque<R21>, pub t4: Vec<Vec<R21>>, pub u4: Vec<R21>, pub t5: Vec<std::collections::VecDeque<R22>>, pub u5: std::collections::VecDeque<R22>, pub t6: Vec<Vec<R22>>, pub u6: Vec<R22>, pub t7: Vec<std::collections::VecDeque<R23>>, pub u7: std::collections::VecDeque<R23>, pub t8: Vec<Vec<R23>>, pub u8: Vec<R23>, pub t9: Vec<std::collections::VecDeque<R24>>, pub u9: std::collections::VecDeque<R24>, pub t10: Vec<Vec<R24>>, pub u10: Vec<R24>, pub t11: Vec<std::collections::VecDeque<R25>>, pub u11: std::collections::VecDeque<R25> }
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
