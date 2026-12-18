#![allow(unused_imports)]
pub mod h0 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: IxSeq<K8, K8> }
}
pub mod h1 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: Vec<super::h0::S> }
}
pub mod h2 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: IxSeq<Addr, K8> }
}
pub mod h3 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: Vec<super::h2::S> }
}
pub mod h4 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: IxSeq<K8, Text> }
}
pub mod h5 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: Vec<super::h4::S> }
}
pub mod h6 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: IxSeq<u64, u64> }
}
pub mod h7 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: Vec<super::h6::S> }
}
pub mod h8 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: IxSeq<K8, Vec<u8>> }
}
pub mod h9 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: Vec<super::h8::S> }
}
pub mod h10 {
    use vals::{k::*, v::*}; use base::*; use serde::Serialize; use std::collections::*;
    #[derive(Serialize, Default)] pub struct S { pub f0: R1, pub f1: R2, pub f2: R3, pub f3: R5, pub f4: Text, pub f5: Addr, pub f6: K8, pub f7: Vec<R4>, pub f8: Option<Addr>, pub f9: Option<K8>, pub f10: Option<Text> }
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
#[inline(never)] pub fn run() -> usize {
    let mut n = 0;
    n += rmp_serde::to_vec_named(&std::hint::black_box(h0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h2::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h3::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h4::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h5::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h6::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h7::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h8::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h9::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(h10::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
