#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod l1;
use l1::L1Map;
use std::hint::black_box;

type Key = [u8; 32];
#[repr(C)]
#[derive(serde::Deserialize)]
pub struct Row {
    first: String,
    second: String,
    nested: L1Map<[u64; 2], [u8; 20]>,
    tail: [u64; 6],
}

const _: () = {
    assert!(std::mem::size_of::<(Key, Row)>() == 160);
    assert!(std::mem::offset_of!(Row, nested) == 48);
    assert!(std::mem::size_of::<([u64; 2], [u8; 20])>() == 40);
};

pub fn discard_vec(v: Vec<(Key, Row)>) { drop(v) }
pub fn discard_row(row: Row) { drop(row) }
pub fn discard_pair(row: (Key, Row)) { drop(row) }

pub fn exercise_all(s: &str) {
    black_box(discard_vec as fn(_));
    black_box(discard_row as fn(_));
    black_box(discard_pair as fn(_));
    let _ = black_box(rmp_serde::from_slice::<L1Map<u64, Row>>(s.as_bytes()));
    let _ = black_box(rmp_serde::from_slice::<L1Map<Key, Row>>(s.as_bytes()));
}
