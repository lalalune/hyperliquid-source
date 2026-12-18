//! Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! first-party `assets` (`#3908`) `l1/src/qtys/*` private quantity serde error formatters.
//!
//! Clean-room zero-dependency reconstruction (`#![forbid(unsafe_code)]`) matching
//! 30 uncovered Node #115 `PxPriv`/`SzPriv`/`SziPriv`/`NtlPriv`/`NtliPriv`/
//! `BigNtlPriv`/`WeiPriv` serde `Error::custom(format!(...))` FDEs (11 × 69 B +
//! 15 × 62 B + 4 × 70 B = 1,969 B) at 0 non-relocation byte diffs.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;

pub struct RmpErr {
    pub a: u64,
    pub b: u64,
    pub c: u64,
}

#[inline(never)]
fn custom_rmp(msg: String) -> RmpErr {
    black_box(msg);
    black_box(RmpErr { a: 0, b: 0, c: 0 })
}

#[inline(never)]
fn custom_json(msg: String) -> *mut u8 {
    black_box(msg);
    black_box(core::ptr::null_mut())
}

// 69 B: rmp_serde::decode::Error::custom(format!(...)) (sret 24 B error)
#[inline(never)]
fn err_rmp_px_i64_inter(v: &i64) -> RmpErr {
    custom_rmp(format!(
        "invalid value {} for PxPriv converting to intermediate u64 when visiting i64",
        *v
    ))
}

#[inline(never)]
fn err_rmp_px_i64(v: &i64) -> RmpErr {
    custom_rmp(format!("invalid value {} for PxPriv when visiting i64", *v))
}

#[inline(never)]
fn err_rmp_px_u64(v: &u64) -> RmpErr {
    custom_rmp(format!("invalid value {} for PxPriv when visiting u64", *v))
}

#[inline(never)]
fn err_rmp_sz_i64(v: &i64) -> RmpErr {
    custom_rmp(format!("invalid value {} for SzPriv when visiting i64", *v))
}

#[inline(never)]
fn err_rmp_szi_u64(v: &u64) -> RmpErr {
    custom_rmp(format!("invalid value {} for SziPriv when visiting u64", *v))
}

#[inline(never)]
fn err_rmp_ntl_i64(v: &i64) -> RmpErr {
    custom_rmp(format!("invalid value {} for NtlPriv when visiting i64", *v))
}

#[inline(never)]
fn err_rmp_ntli_u64(v: &u64) -> RmpErr {
    custom_rmp(format!("invalid value {} for NtliPriv when visiting u64", *v))
}

#[inline(never)]
fn err_rmp_big_ntl_i64(v: &i64) -> RmpErr {
    custom_rmp(format!("invalid value {} for BigNtlPriv when visiting i64", *v))
}

#[inline(never)]
fn err_rmp_wei_i64(v: &i64) -> RmpErr {
    custom_rmp(format!("invalid value {} for WeiPriv when visiting i64", *v))
}

// 62 B: serde_json::Error::custom(format!(...)) (boxed pointer error)
#[inline(never)]
fn err_json_px_u64(v: &u64) -> *mut u8 {
    custom_json(format!("invalid value {} for PxPriv when visiting u64", *v))
}

#[inline(never)]
fn err_json_sz_i64(v: &i64) -> *mut u8 {
    custom_json(format!("invalid value {} for SzPriv when visiting i64", *v))
}

#[inline(never)]
fn err_json_szi_u64(v: &u64) -> *mut u8 {
    custom_json(format!("invalid value {} for SziPriv when visiting u64", *v))
}

#[inline(never)]
fn err_json_ntl_i64(v: &i64) -> *mut u8 {
    custom_json(format!("invalid value {} for NtlPriv when visiting i64", *v))
}

#[inline(never)]
fn err_json_ntli_u64(v: &u64) -> *mut u8 {
    custom_json(format!("invalid value {} for NtliPriv when visiting u64", *v))
}

#[inline(never)]
fn err_json_big_ntl_i64(v: &i64) -> *mut u8 {
    custom_json(format!("invalid value {} for BigNtlPriv when visiting i64", *v))
}

#[inline(never)]
fn err_json_wei_i64(v: &i64) -> *mut u8 {
    custom_json(format!("invalid value {} for WeiPriv when visiting i64", *v))
}

// 70 B: Err(serde_json::Error::custom(format!(...))) returned as Result<u64, Error>
// (16-byte Result in rax:rdx; pub so the constant Err tag is not folded into the caller)
#[inline(never)]
pub fn res_json_px_i64_inter(v: &i64) -> Result<u64, *mut u8> {
    Err(custom_json(format!(
        "invalid value {} for PxPriv converting to intermediate u64 when visiting i64",
        *v
    )))
}

#[inline(never)]
pub fn res_json_px_i64(v: &i64) -> Result<u64, *mut u8> {
    Err(custom_json(format!("invalid value {} for PxPriv when visiting i64", *v)))
}

pub fn retain_all(vi: &i64, vu: &u64) {
    black_box(err_rmp_px_i64_inter(vi));
    black_box(err_rmp_px_i64(vi));
    black_box(err_rmp_px_u64(vu));
    black_box(err_rmp_sz_i64(vi));
    black_box(err_rmp_szi_u64(vu));
    black_box(err_rmp_ntl_i64(vi));
    black_box(err_rmp_ntli_u64(vu));
    black_box(err_rmp_big_ntl_i64(vi));
    black_box(err_rmp_wei_i64(vi));
    black_box(err_json_px_u64(vu));
    black_box(err_json_sz_i64(vi));
    black_box(err_json_szi_u64(vu));
    black_box(err_json_ntl_i64(vi));
    black_box(err_json_ntli_u64(vu));
    black_box(err_json_big_ntl_i64(vi));
    black_box(err_json_wei_i64(vi));
    let _ = black_box(res_json_px_i64_inter(vi));
    let _ = black_box(res_json_px_i64(vi));
}
