// SPDX-License-Identifier: MIT
//! Reconstruction of node 115 FDE 0x483c2f0 (432 B): the derived
//! `OutcomeSideSpec` visitor `visit_seq` over a msgpack bin payload, i.e. a serde
//! `SeqDeserializer` of `u8` with the rmp_serde error type. Called from rmp_serde
//! `any_inner` at 0x4bb6490.
//!
//! Observed: the expected-length text "struct OutcomeSideSpec with 2 elements";
//! element 0 is an 8-byte value whose visitor rejects u8 (inlined invalid_type);
//! element 1 is a String (out-of-line `Visitor::visit_u8` 0x5891f90 and the
//! i64::MIN niche check); count overflow at serde_core de/value.rs:1096.
//! Inferred: the field names `t` and `n` and `Token(u64)`, from the RE-008 state
//! decoder model. Module `other` holds stand-ins for the other users of the same
//! serde instances in the real crate: a second Token-bearing struct keeps the
//! Token decoder in its own codegen unit, String users keep `visit_u8` shared,
//! and a tuple decoder gives `invalid_length` a second Expected vtable.
#![forbid(unsafe_code)]

use serde::Deserialize;

pub mod types {
    #[derive(serde::Deserialize, Clone, Copy)]
    pub struct Token(pub u64);
}
pub use types::Token;

#[derive(Deserialize)]
pub struct OutcomeSideSpec {
    pub t: Token,
    pub n: String,
}

fn use_it<T: serde::de::DeserializeOwned>(b: &[u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b));
}

pub mod other {
    #[derive(serde::Deserialize)]
    pub struct A { pub a: String, pub b: u64 }
    #[derive(serde::Deserialize)]
    pub struct B { pub a: u32, pub b: String }
    #[derive(serde::Deserialize)]
    pub struct C { pub a: String, pub b: String }
    #[derive(serde::Deserialize)]
    pub struct D { pub t: super::Token, pub b: u64 }
    pub fn run(b: &[u8]) {
        super::use_it::<D>(b);
        super::use_it::<A>(b);
        super::use_it::<B>(b);
        super::use_it::<C>(b);
        super::use_it::<Vec<String>>(b);
        super::use_it::<(String, u64)>(b);
    }
}

pub fn run(b: &[u8]) {
    other::run(b);
    use_it::<OutcomeSideSpec>(b);
}
