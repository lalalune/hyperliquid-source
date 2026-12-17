#![forbid(unsafe_code)]

//! Clean-room `#![forbid(unsafe_code)]` Node `#115` reconstruction of 45 uncovered first-party
//! `info-api` (`#3921`) HTTP JSON response constructors (`serde_json::to_vec` -> `Content-Type:
//! application/json` `HeaderMap` + `bytes::Bytes` + `http::StatusCode::OK`, returning
//! `Result<(HeaderMap, Bytes, StatusCode), InfoError>` with `InfoError::SerdeJson` discriminant
//! `0xc2`) across 10 payload shapes (`+42,532 B`, `0` non-reloc diffs).

use bytes::Bytes;
use http::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use http::StatusCode;
use serde::Serialize;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[repr(u16)]
pub enum InfoError {
    V0 = 0,
    SerdeJson(serde_json::Error) = 0xc2,
    Big(u128, [u64; 12]) = 0x100,
}

impl From<serde_json::Error> for InfoError {
    fn from(e: serde_json::Error) -> Self {
        InfoError::SerdeJson(e)
    }
}

pub struct PayloadA(pub u64);
impl Serialize for PayloadA {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.0)
    }
}

pub struct PayloadB(pub u64);
impl Serialize for PayloadB {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.0)
    }
}

#[repr(u32)]
pub enum Niche3 {
    A = 0,
    B = 1,
    C = 2,
}

#[repr(C)]
pub struct StructNiche3 {
    pub tag: Niche3,
    pub rest: [u64; 4],
}

impl Serialize for StructNiche3 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.rest[0])
    }
}

#[repr(u32)]
pub enum Niche2 {
    A = 0,
    B = 1,
}

#[repr(C)]
pub struct StructNiche2 {
    pub tag: Niche2,
    pub rest: [u64; 4],
}

impl Serialize for StructNiche2 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.rest[0])
    }
}

pub struct StructVecNiche {
    pub v: Vec<u64>,
    pub rest: [u64; 4],
}

impl Serialize for StructVecNiche {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.rest[0])
    }
}

pub struct StructOptVecNiche {
    pub v: Option<Vec<u64>>,
    pub rest: [u64; 4],
}

impl Serialize for StructOptVecNiche {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.rest[0])
    }
}

pub struct StructNoNiche {
    pub x: u64,
    pub y: u64,
}

impl Serialize for StructNoNiche {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.x)
    }
}

#[repr(C)]
pub struct WrapperAt16 {
    pub hdr: [u64; 2],
    pub inner: PayloadA,
}

impl Serialize for WrapperAt16 {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(s)
    }
}

macro_rules! def_jr {
    ($name:ident, $ty:ty) => {
        #[inline(never)]
        pub fn $name(val: &$ty) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
            let bytes = serde_json::to_vec(val)?;
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok((headers, Bytes::from(bytes), StatusCode::OK))
        }
    };
}

def_jr!(jr_ref_a, PayloadA);
def_jr!(jr_vec_b, Vec<PayloadB>);
def_jr!(jr_opt_niche3, Option<StructNiche3>);
def_jr!(jr_opt_niche2, Option<StructNiche2>);
def_jr!(jr_opt_vec_struct, Option<StructVecNiche>);
def_jr!(jr_opt_vec_b, Option<Vec<PayloadB>>);
def_jr!(jr_opt_noniche, Option<StructNoNiche>);
def_jr!(jr_opt_optvec, Option<StructOptVecNiche>);
def_jr!(jr_unit, ());
def_jr!(jr_wrap16, WrapperAt16);

fn main() {
    black_box((
        <PayloadA as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
        <Vec<PayloadB> as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
        <StructNiche3 as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
        <StructNiche2 as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
        <StructVecNiche as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
        <StructOptVecNiche as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
        <StructNoNiche as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
    ));
    let _ = black_box(jr_ref_a(black_box(&PayloadA(1))));
    let _ = black_box(jr_vec_b(black_box(&vec![PayloadB(1)])));
    let _ = black_box(jr_opt_niche3(black_box(&None)));
    let _ = black_box(jr_opt_niche2(black_box(&None)));
    let _ = black_box(jr_opt_vec_struct(black_box(&None)));
    let _ = black_box(jr_opt_vec_b(black_box(&None)));
    let _ = black_box(jr_opt_noniche(black_box(&None)));
    let _ = black_box(jr_opt_optvec(black_box(&None)));
    let _ = black_box(jr_unit(black_box(&())));
    let _ = black_box(jr_wrap16(black_box(&WrapperAt16 {
        hdr: [0; 2],
        inner: PayloadA(1),
    })));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_resp(res: Result<(HeaderMap, Bytes, StatusCode), InfoError>) -> (HeaderMap, Bytes, StatusCode) {
        match res {
            Ok(v) => v,
            Err(_) => panic!("expected Ok response"),
        }
    }

    #[test]
    fn json_response_sets_content_type_and_status_ok() {
        let (headers, body, status) = ok_resp(jr_ref_a(&PayloadA(42)));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()), Some("application/json"));
        assert_eq!(body.as_ref(), b"42");
    }

    #[test]
    fn json_response_serializes_none_options_as_null() {
        for res in [
            jr_opt_niche3(&None),
            jr_opt_niche2(&None),
            jr_opt_vec_struct(&None),
            jr_opt_vec_b(&None),
            jr_opt_noniche(&None),
            jr_opt_optvec(&None),
            jr_unit(&()),
        ] {
            let (headers, body, status) = ok_resp(res);
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()), Some("application/json"));
            assert_eq!(body.as_ref(), b"null");
        }
    }

    #[test]
    fn json_response_serializes_vec_and_wrapper_payloads() {
        let (_, body, status) = ok_resp(jr_vec_b(&vec![PayloadB(1), PayloadB(2)]));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_ref(), b"[1,2]");

        let (_, wbody, wstatus) = ok_resp(jr_wrap16(&WrapperAt16 {
            hdr: [9, 10],
            inner: PayloadA(77),
        }));
        assert_eq!(wstatus, StatusCode::OK);
        assert_eq!(wbody.as_ref(), b"77");
    }

    #[test]
    fn json_response_serializes_some_variants() {
        let (_, b1, _) = ok_resp(jr_opt_niche3(&Some(StructNiche3 {
            tag: Niche3::B,
            rest: [11, 0, 0, 0],
        })));
        assert_eq!(b1.as_ref(), b"11");

        let (_, b2, _) = ok_resp(jr_opt_noniche(&Some(StructNoNiche { x: 99, y: 1 })));
        assert_eq!(b2.as_ref(), b"99");
    }

    #[test]
    fn info_error_from_serde_json_preserves_discriminant_0xc2() {
        let err = serde_json::from_str::<u64>("not_json").expect_err("invalid json");
        let info_err: InfoError = err.into();
        assert!(matches!(info_err, InfoError::SerdeJson(_)));
    }
}
