use std::collections::BTreeMap;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum E2 {
    A(bool),
    B(u64, F3),
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum F3 {
    X,
    Y,
    Z,
}
type Value = [u64; 4];
#[no_mangle]
pub fn first(m: &BTreeMap<E2, Value>, key: &E2) -> bool {
    m.contains_key(key)
}
#[no_mangle]
pub fn second(m: &mut BTreeMap<E2, Value>, key: E2, v: Value) -> Option<Value> {
    m.insert(key, v)
}
