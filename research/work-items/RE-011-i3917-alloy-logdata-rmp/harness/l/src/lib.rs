#![forbid(unsafe_code)]
use serde::Serialize;
use std::hint::black_box;
pub mod evm;
pub mod fill0;
pub mod fill1;
pub mod fill2;
pub mod fill3;
use evm::*;

#[inline(never)]
fn rmp_ref<T: Serialize>(v: &T, named: bool) -> Vec<u8> {
    if named { rmp_serde::to_vec_named(v).unwrap() } else { rmp_serde::to_vec(v).unwrap() }
}
#[inline(never)]
fn rmp_inline<T: Serialize>(v: &T) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new());
    v.serialize(&mut s).unwrap();
    s.into_inner()
}
#[inline(never)]
fn json<T: Serialize>(v: &T) -> Vec<u8> { serde_json::to_vec(v).unwrap() }
fn all<T: Serialize>(v: &T) { black_box((rmp_ref(v, black_box(true)), rmp_inline(v), json(v))); }

pub fn exercise() {
    if let Some(r) = black_box(None::<fill0::All>) { all(&r); }
    if let Some(r) = black_box(None::<fill1::All>) { all(&r); }
    if let Some(r) = black_box(None::<fill2::All>) { all(&r); }
    if let Some(r) = black_box(None::<fill3::All>) { all(&r); }

    if let Some(r) = black_box(None::<Peers>) { all(&r); }
    if let Some(r) = black_box(None::<Rows>) { all(&r); all(r.1); for x in r.2 { all(x); } for x in r.3 { all(x); } all(&r.1.system_txs); all(&r.1.receipts); }
}
