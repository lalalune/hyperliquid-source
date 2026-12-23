use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[repr(C)]
pub struct Payload(pub [u64; 12], pub Variant);
#[repr(C)]
pub struct Fields(
    pub Option<u64>,
    pub [u64; 4],
    pub Vec<u64>,
    pub [u64; 2],
    pub Option<Vec<[u8; 32]>>,
);
pub enum Variant {
    A(Fields),
    B(u64, Fields),
}
pub enum Additional {
    Tree(BTreeMap<u64, Payload>),
    Deque(VecDeque<(u64, Payload)>),
}
pub struct Value {
    pub indices: BTreeSet<usize>,
    pub first: VecDeque<u64>,
    pub additional: Additional,
}
pub fn release(v: Value) {
    drop(v)
}
pub fn clear_more(a: Additional) {
    drop(a)
}
pub fn clear_set(a: BTreeSet<usize>) {
    drop(a)
}
pub fn release_all(v: Vec<Value>) {
    drop(v)
}
const _: () = assert!(std::mem::size_of::<Payload>() == 216);
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Value>() == 88 && size_of::<Option<Value>>() == 88);
    assert!(offset_of!(Value, indices) == 64);
    assert!(offset_of!(Value, first) == 0);
    assert!(offset_of!(Value, additional) == 32);
};
