pub mod st {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub t0: Vec<std::collections::VecDeque<Addr>>, pub u0: std::collections::VecDeque<Addr>, pub t1: Vec<std::collections::BTreeSet<Addr>>, pub u1: std::collections::BTreeSet<Addr>, pub t2: Vec<Vec<Addr>>, pub u2: Vec<Addr>, pub t3: Vec<std::collections::VecDeque<Text>>, pub u3: std::collections::VecDeque<Text>, pub t4: Vec<std::collections::BTreeSet<Text>>, pub u4: std::collections::BTreeSet<Text>, pub t5: Vec<Vec<Text>>, pub u5: Vec<Text>, pub t6: Vec<std::collections::VecDeque<K32>>, pub u6: std::collections::VecDeque<K32>, pub t7: Vec<std::collections::BTreeSet<K32>>, pub u7: std::collections::BTreeSet<K32>, pub t8: Vec<Vec<K32>>, pub u8: Vec<K32>, pub t9: Vec<std::collections::VecDeque<K16>>, pub u9: std::collections::VecDeque<K16>, pub t10: Vec<std::collections::BTreeSet<K16>>, pub u10: std::collections::BTreeSet<K16>, pub t11: Vec<Vec<K16>>, pub u11: Vec<K16> }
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
