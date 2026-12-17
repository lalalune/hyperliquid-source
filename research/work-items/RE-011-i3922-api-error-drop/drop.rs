// SPDX-License-Identifier: MIT
// Node #115, RE-011 #3922. Layout-only drop harness.
// Nested payloads adapted from RE-005-node115-error-drop-glue (tag 352).
// ErrorObject model from RE-011-node115-evm-rpc-identity-batch-7/rpc.rs.
#![allow(dead_code)]
mod galloc {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}
use std::borrow::Cow;
pub struct ErrorObject {
    pub code: ErrorCode,
    pub message: Cow<'static, str>,
    pub data: Option<Cow<'static, RawValue>>,
}
#[repr(transparent)]
pub struct RawValue(pub str);
impl ToOwned for RawValue {
    type Owned = Box<RawValue>;
    fn to_owned(&self) -> Box<RawValue> {
        panic!()
    }
}
pub enum ErrorCode {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    Server(i32),
}
#[repr(align(16))]
pub enum Inner {
    I0([u64; 11]),
    I1([u8; 3]),
    I2,
    I3(u64, E3),
    I4,
    I5,
    I6,
    I7,
    I8,
    I9,
    I10,
    I11,
    I12,
    I13,
    I14,
    I15(u64, T),
    I16,
    I17,
    I18,
    I19,
    I20,
    I21(String),
    I22,
    I23,
    I24,
    I25,
    I26,
    I27(String),
    I28,
    I29(String),
    I30(String),
    I31(u64, String),
    I32,
    I33,
    I34(u64, u64, ErrorObject),
    I35,
    I36(Box<dyn std::error::Error + Send + Sync>),
}
pub enum E3 {
    A0,
    A1,
    A2,
    A3,
    A4,
    A5,
    A6,
    A7,
    A8,
    A9,
    A10,
    A11(T),
    A12,
    A13(Box<dyn std::error::Error + Send + Sync>),
}
pub mod tm {
    use super::*;
    pub enum T {
        T0([u64; 4]),
        T1(u64),
        T2(u64),
        T3(u64),
        T4(u64),
        T5(u64),
        T6(u64),
        T7(u64),
        T8(u64),
        T9(u64),
        T10(u64),
        T11(u64),
        T12(u64),
        T13(u64),
        T14(u64),
        T15(u64),
        T16(u64),
        T17(u64),
        T18(u64),
        T19(u64),
        T20(u64),
        T21(u64),
        T22(Option<bytes::Bytes>),
        T23(S),
        T24(u64),
        T25(u64),
        T26(u64),
        T27(u64),
        T28(u64),
        T29(u64),
        T30(u64),
        T31(u64),
        T32(u64),
        T33(u64),
        T34(u64),
        T35(u64),
        T36(u64),
        T37(Box<dyn std::error::Error + Send + Sync>),
    }
}
pub use tm::T;
pub enum S {
    U0,
    U1,
    A(String),
    U3,
}
pub enum Detail {
    First(u64),
    Second(u64, u64, u64),
    Wrapped(anyhow::Error),
    Text(String),
    Other(String),
}
pub enum Error {
    Api(Inner),
    MissingRequestIp,
    RateLimited,
    Detail(Detail),
}
const _: () = assert!(size_of::<Error>() == 96);
const _: () = assert!(align_of::<Error>() == 16 && size_of::<ErrorObject>() == 56);

// Expose both compiler-generated destructors, including the independent
// ErrorObject path also called from tag 34.
#[no_mangle]
pub static DROP_ERROR: unsafe fn(*mut Error) = core::ptr::drop_in_place::<Error>;
#[no_mangle]
pub static DROP_OBJECT: unsafe fn(*mut ErrorObject) = core::ptr::drop_in_place::<ErrorObject>;
