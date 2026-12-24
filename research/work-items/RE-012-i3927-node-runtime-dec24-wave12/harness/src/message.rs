//! Layout stand-in for the enum dropped by 0x2308ae0.
use std::collections::{BTreeMap, VecDeque};
pub type User = [u8; 20];
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct Row {
    pub name: String,
    pub rest: [u64; 6],
}
pub struct Named {
    pub name: String,
    pub id: u64,
}
/// Variant names only count the cases of the jump table. Fields show what is dropped and where.
pub enum Inner {
    V0(u64),
    V1(u64),
    V2(u64),
    V3(u64),
    V4(u64),
    V5(u64),
    V6(u64),
    V7(u64),
    V8(String, String),
    V9(String, String),
    V10(String, Vec<Named>),
    V11(String),
    V12(u64),
    V13(u64),
    V14(u64),
    V15(Option<u64>, String, String),
    V16(String),
    V17(String),
    V18(String),
    V19(String),
    V20(String),
    V21(String, String, String, String),
    V22(String),
    V23(String, String),
    V24(String),
}
/// The vector of 20-byte rows lends its capacity as the tag of all other variants.
pub enum Outer {
    V0(u64),
    V1(u64),
    V2(u64),
    V3(Vec<User>, Inner),
    V4(L1Map<u64, [u64; 3]>),
    V5(Vec<Row>),
    V6(u64),
    V7(String),
}
