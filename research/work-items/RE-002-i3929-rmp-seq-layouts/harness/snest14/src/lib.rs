pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<Vec<R25>>, pub u0: Vec<R25>, pub t1: Vec<std::collections::VecDeque<R26>>, pub u1: std::collections::VecDeque<R26>, pub t2: Vec<Vec<R26>>, pub u2: Vec<R26>, pub t3: Vec<std::collections::VecDeque<R27>>, pub u3: std::collections::VecDeque<R27>, pub t4: Vec<Vec<R27>>, pub u4: Vec<R27>, pub t5: Vec<std::collections::VecDeque<R28>>, pub u5: std::collections::VecDeque<R28>, pub t6: Vec<Vec<R28>>, pub u6: Vec<R28>, pub t7: Vec<std::collections::VecDeque<R29>>, pub u7: std::collections::VecDeque<R29>, pub t8: Vec<Vec<R29>>, pub u8: Vec<R29>, pub t9: Vec<std::collections::VecDeque<R30>>, pub u9: std::collections::VecDeque<R30>, pub t10: Vec<Vec<R30>>, pub u10: Vec<R30>, pub t11: Vec<std::collections::VecDeque<(K8, K8)>>, pub u11: std::collections::VecDeque<(K8, K8)> }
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
