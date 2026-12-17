#![forbid(unsafe_code)]
//! Clean-room Rust 1.95.0 reconstruction of the remaining 8 first-party `info-api` (#3921)
//! HTTP JSON response constructors in Node #115 (`0x2ef7ac0..0x2f0087b`, `+8,764 B`):
//! - `jr_opt_bool` (`0x2ef7ac0`, `807 B`): `Option<bool>` passed by value
//! - `jr_u64` (`0x2f00030`, `896 B`): `u64` scalar with non-inlined `serialize_u64`
//! - `jr_sd104` (`0x2ef94c0`, `1,148 B`): `SetOrDeque<Elem104>` (`BTreeSet` / `VecDeque` union, 104 B stride)
//! - `jr_sd48` (`0x2ef9940`, `1,160 B`): `SetOrDeque<Elem48>` (48 B stride)
//! - `jr_sd96` (`0x2efd200`, `1,160 B`): `SetOrDeque<Elem96>` (96 B stride)
//! - `jr_sd80` (`0x2eff060`, `1,160 B`): `SetOrDeque<Elem80>` (80 B stride)
//! - `jr_opt_sd40` (`0x2efbad0`, `1,206 B`): `Option<SetOrDeque<Elem40>>` (40 B stride, double `Cap` niche)
//! - `jr_opt_pair` (`0x2f003b0`, `1,227 B`): `Option<(Vec<ElemA>, Vec<ElemB>)>` (2-tuple JSON array)

use bytes::Bytes;
use http::header::{HeaderValue, CONTENT_TYPE};
use http::{HeaderMap, StatusCode};
use serde::{Serialize, Serializer};
use std::collections::{BTreeSet, VecDeque};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(u16)]
pub enum InfoError {
    #[allow(dead_code)]
    SerdeJson(serde_json::Error) = 0xc2,
    #[allow(dead_code)]
    Big(u128, [u64; 12]) = 0x100,
}

impl From<serde_json::Error> for InfoError {
    fn from(e: serde_json::Error) -> Self {
        InfoError::SerdeJson(e)
    }
}

#[inline(always)]
fn json_resp_ref<T: Serialize>(val: &T) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    let bytes = serde_json::to_vec(val)?;
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok((headers, Bytes::from(bytes), StatusCode::OK))
}

#[inline(always)]
fn json_resp_val<T: Serialize>(val: T) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    let bytes = serde_json::to_vec(&val)?;
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok((headers, Bytes::from(bytes), StatusCode::OK))
}

pub enum Either<L, R> {
    Left(L),
    Right(R),
}

impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Either::Left(l) => l.next(),
            Either::Right(r) => r.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Either::Left(l) => l.size_hint(),
            Either::Right(r) => r.size_hint(),
        }
    }
}

pub struct SetOrDequeIter<'a, T>(
    Either<std::collections::btree_set::Iter<'a, T>, std::collections::vec_deque::Iter<'a, T>>,
);

impl<'a, T> Iterator for SetOrDequeIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

pub enum SetOrDeque<T> {
    Set(BTreeSet<T>),
    Deque(VecDeque<T>),
}

impl<T: Serialize> Serialize for SetOrDeque<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match self {
            SetOrDeque::Set(set) => Either::Left(set.iter()),
            SetOrDeque::Deque(dq) => Either::Right(dq.iter()),
        };
        s.collect_seq(SetOrDequeIter(it))
    }
}

macro_rules! mk_elem {
    ($name:ident, $n:expr) => {
        #[derive(Ord, PartialOrd, Eq, PartialEq)]
        pub struct $name(pub [u64; $n]);
        impl Serialize for $name {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                if self.0[0] == 1 {
                    return Err(serde::ser::Error::custom("e"));
                }
                s.serialize_u64(self.0[0])
            }
        }
    };
}

mk_elem!(Elem40, 5);
mk_elem!(Elem48, 6);
mk_elem!(Elem80, 10);
mk_elem!(Elem96, 12);
mk_elem!(Elem104, 13);
mk_elem!(ElemA, 4);
mk_elem!(ElemB, 7);

#[inline(never)]
fn ser_u64_helper<S: Serializer>(s: S, v: u64) -> Result<S::Ok, S::Error> {
    s.serialize_u64(v)
}

pub struct U64NonInline(pub u64);

impl Serialize for U64NonInline {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        ser_u64_helper(s, self.0)
    }
}

#[inline(never)]
pub fn jr_opt_bool(v: Option<bool>) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    json_resp_val(v)
}

#[inline(never)]
pub fn jr_u64(v: U64NonInline) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    json_resp_val(v)
}

#[inline(never)]
pub fn jr_sd104(v: &SetOrDeque<Elem104>) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    json_resp_ref(v)
}

#[inline(never)]
pub fn jr_sd48(v: &SetOrDeque<Elem48>) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    json_resp_ref(v)
}

#[inline(never)]
pub fn jr_sd96(v: &SetOrDeque<Elem96>) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    json_resp_ref(v)
}

#[inline(never)]
pub fn jr_sd80(v: &SetOrDeque<Elem80>) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    json_resp_ref(v)
}

#[inline(never)]
pub fn jr_opt_sd40(v: &Option<SetOrDeque<Elem40>>) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    json_resp_ref(v)
}

#[inline(never)]
pub fn jr_opt_pair(
    v: &Option<(Vec<ElemA>, Vec<ElemB>)>,
) -> Result<(HeaderMap, Bytes, StatusCode), InfoError> {
    json_resp_ref(v)
}

fn main() {
    let _ = std::hint::black_box(jr_opt_bool(std::hint::black_box(Some(true))));
    let _ = std::hint::black_box(jr_u64(std::hint::black_box(U64NonInline(42))));
    let _ = std::hint::black_box(jr_sd104(std::hint::black_box(&SetOrDeque::Set(BTreeSet::new()))));
    let _ = std::hint::black_box(jr_sd48(std::hint::black_box(&SetOrDeque::Set(BTreeSet::new()))));
    let _ = std::hint::black_box(jr_sd96(std::hint::black_box(&SetOrDeque::Set(BTreeSet::new()))));
    let _ = std::hint::black_box(jr_sd80(std::hint::black_box(&SetOrDeque::Set(BTreeSet::new()))));
    let _ = std::hint::black_box(jr_opt_sd40(std::hint::black_box(&None)));
    let _ = std::hint::black_box(jr_opt_pair(std::hint::black_box(&None)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_resp(r: Result<(HeaderMap, Bytes, StatusCode), InfoError>) -> (HeaderMap, Bytes, StatusCode) {
        match r {
            Ok(v) => v,
            Err(_) => panic!("expected Ok response"),
        }
    }

    #[test]
    fn opt_bool_and_u64_json_responses() {
        for (val, expected) in [
            (None, b"null".as_slice()),
            (Some(false), b"false".as_slice()),
            (Some(true), b"true".as_slice()),
        ] {
            let (h, b, s) = ok_resp(jr_opt_bool(val));
            assert_eq!(s, StatusCode::OK);
            assert_eq!(h.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()), Some("application/json"));
            assert_eq!(&b[..], expected);
        }
        for n in [0u64, 42, 9999, 10000, u64::MAX] {
            let (h, b, s) = ok_resp(jr_u64(U64NonInline(n)));
            assert_eq!(s, StatusCode::OK);
            assert_eq!(h.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()), Some("application/json"));
            assert_eq!(&b[..], n.to_string().as_bytes());
        }
    }

    #[test]
    fn set_or_deque_both_variants_and_wrapped_ring_buffer() {
        let mut set = BTreeSet::new();
        set.insert(Elem48([10, 0, 0, 0, 0, 0]));
        set.insert(Elem48([20, 0, 0, 0, 0, 0]));
        let (_, b, s) = ok_resp(jr_sd48(&SetOrDeque::Set(set)));
        assert_eq!(s, StatusCode::OK);
        assert_eq!(&b[..], b"[10,20]");

        // Exercise wrapped VecDeque ring buffer (head > tail)
        let mut dq = VecDeque::with_capacity(4);
        dq.push_back(Elem48([2, 0, 0, 0, 0, 0]));
        dq.push_back(Elem48([3, 0, 0, 0, 0, 0]));
        dq.push_front(Elem48([7, 0, 0, 0, 0, 0]));
        let (_, b2, _) = ok_resp(jr_sd48(&SetOrDeque::Deque(dq)));
        assert_eq!(&b2[..], b"[7,2,3]");

        let (_, b3, _) = ok_resp(jr_sd104(&SetOrDeque::Deque(VecDeque::new())));
        assert_eq!(&b3[..], b"[]");
    }

    #[test]
    fn opt_set_or_deque_and_opt_pair_none_and_some() {
        let (_, b_none, _) = ok_resp(jr_opt_sd40(&None));
        assert_eq!(&b_none[..], b"null");

        let mut dq = VecDeque::new();
        dq.push_back(Elem40([9, 0, 0, 0, 0]));
        let (_, b_some, _) = ok_resp(jr_opt_sd40(&Some(SetOrDeque::Deque(dq))));
        assert_eq!(&b_some[..], b"[9]");

        let (_, p_none, _) = ok_resp(jr_opt_pair(&None));
        assert_eq!(&p_none[..], b"null");

        let pair = Some((vec![ElemA([4, 0, 0, 0])], vec![ElemB([5, 0, 0, 0, 0, 0, 0]), ElemB([6, 0, 0, 0, 0, 0, 0])]));
        let (_, p_some, _) = ok_resp(jr_opt_pair(&pair));
        assert_eq!(&p_some[..], b"[[4],[5,6]]");
    }

    #[test]
    fn error_propagation_maps_to_info_error_serde_json() {
        let mut dq = VecDeque::new();
        dq.push_back(Elem80([1, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(matches!(jr_sd80(&SetOrDeque::Deque(dq)), Err(InfoError::SerdeJson(_))));

        let bad_pair = Some((vec![ElemA([1, 0, 0, 0])], vec![]));
        assert!(matches!(jr_opt_pair(&bad_pair), Err(InfoError::SerdeJson(_))));
    }

    #[test]
    fn layout_invariants_match_node115_strides() {
        assert_eq!(std::mem::size_of::<Elem40>(), 40);
        assert_eq!(std::mem::size_of::<Elem48>(), 48);
        assert_eq!(std::mem::size_of::<Elem80>(), 80);
        assert_eq!(std::mem::size_of::<Elem96>(), 96);
        assert_eq!(std::mem::size_of::<Elem104>(), 104);
        // SetOrDeque uses VecDeque RawVec Cap niche (0x8000000000000000), size 32 B
        assert_eq!(std::mem::size_of::<SetOrDeque<Elem48>>(), 32);
        // Option<SetOrDeque> uses second Cap niche (0x8000000000000001), still 32 B
        assert_eq!(std::mem::size_of::<Option<SetOrDeque<Elem40>>>(), 32);
    }
}
