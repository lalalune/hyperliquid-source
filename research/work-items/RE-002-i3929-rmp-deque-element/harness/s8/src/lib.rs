pub mod a0 {
    use vals::{k::*, v::*}; use serde::Serialize; use std::collections::VecDeque;
    #[derive(Serialize, Default)] pub struct S { pub q: VecDeque<R10> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a1 {
    use vals::{k::*, v::*}; use serde::Serialize; use std::collections::VecDeque;
    #[derive(Serialize, Default)] pub struct S { pub q: VecDeque<(R5, R5)> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a2 {
    use vals::{k::*, v::*}; use serde::Serialize; use std::collections::VecDeque;
    #[derive(Serialize, Default)] pub struct S { pub q: VecDeque<(K8, K24, K16, K32)> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a3 {
    use vals::{k::*, v::*}; use serde::Serialize; use std::collections::VecDeque;
    #[derive(Serialize, Default)] pub struct S { pub q: VecDeque<(u64, R9)> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a4 {
    use vals::{k::*, v::*}; use serde::Serialize; use std::collections::VecDeque;
    #[derive(Serialize, Default)] pub struct S { pub q: VecDeque<(K40, K40)> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod a5 {
    use vals::{k::*, v::*}; use serde::Serialize; use std::collections::VecDeque;
    #[derive(Serialize, Default)] pub struct S { pub q: VecDeque<(R2, R8)> }
    #[derive(Serialize, Default)] pub struct T { pub n: Vec<S> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s8: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s8: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s8: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
#[inline(never)] pub fn run() -> usize {
    let mut n = 0;
    n += rmp_serde::to_vec_named(&std::hint::black_box(a0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a0::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a1::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a2::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a2::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a3::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a3::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a4::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a4::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a5::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(a5::T::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
