//! Stand-ins for the tables, the error and the writer of the node.
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
};
pub mod lists;

type Tree = BTreeMap<u64, [u64; 11]>;
type Table<R> = Result<VecDeque<R>, Tree>;
/// Row of the second table; only its type differs from the first one's.
#[derive(Clone)]
pub struct Row(u64, [u64; 11]);
#[derive(Clone)]
pub struct Wrap<T>(T);
#[derive(Clone)]
pub struct Tables {
    a: Wrap<Table<(u64, [u64; 11])>>,
    b: Wrap<Table<Row>>,
    rest: [u64; 4],
}
pub struct Kinds(pub u8);
impl From<Kinds> for u8 {
    fn from(k: Kinds) -> u8 {
        k.0
    }
}
/// Error with a byte tag of 0x44 values, so that the tag of `Ok(())` is 0x44. No part of it unwinds when dropped.
#[rustfmt::skip]
pub enum NodeError {
    A(String), B(String, String), C(Box<[u64; 9]>), D(Vec<String>), E(Vec<u32>, String), F(Box<[u64; 4]>, String),
    G([u64; 8]), H(u8, u8),
    U08, U09, U0A, U0B, U0C, U0D, U0E, U0F, U10, U11, U12, U13, U14, U15, U16,
    U17, U18, U19, U1A, U1B, U1C, U1D, U1E, U1F, U20, U21, U22, U23, U24, U25,
    U26, U27, U28, U29, U2A, U2B, U2C, U2D, U2E, U2F, U30, U31, U32, U33, U34,
    U35, U36, U37, U38, U39, U3A, U3B, U3C, U3D, U3E, U3F, U40, U41, U42, U43,
}
/// Opaque work that may unwind.
#[inline(never)]
fn opaque() {
    if black_box(3) == 1 {
        panic!();
    }
}
/// Generic, so that the instance made here is shared and later crates reach it through the GOT.
#[inline(never)]
pub fn write<T: Into<u8>>(kind: T, height: u64, value: Tables, dir: &u64) -> Result<(), NodeError> {
    black_box((kind.into(), height, &value, dir));
    opaque();
    if black_box(false) {
        Err(black_box(NodeError::G([0; 8])))
    } else {
        Ok(())
    }
}
pub fn keep(t: Tables) {
    black_box(write(Kinds(black_box(1)), 2, t, &black_box(3)).is_ok());
}
