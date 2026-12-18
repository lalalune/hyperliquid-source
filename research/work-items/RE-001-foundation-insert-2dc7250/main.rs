// MIT. Layout witnesses only. Build for static analysis and never run.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;

#[repr(u64)]
pub enum Tag {
    A,
    B,
}

#[repr(C)]
pub struct Payload {
    tag: Tag,
    head: [u64; 5],
    first: Vec<u64>,
    extra: [u64; 2],
    second: Option<Vec<[u64; 4]>>,
    tail: [u64; 12],
}

pub enum Value {
    First(Payload, u64),
    Second(Payload),
}

const _: () = {
    assert!(std::mem::offset_of!(Payload, first) == 48);
    assert!(std::mem::offset_of!(Payload, second) == 88);
    assert!(std::mem::size_of::<Payload>() == 208);
    assert!(std::mem::size_of::<Value>() == 216);
    assert!(std::mem::size_of::<Option<Value>>() == 216);
    assert!(std::mem::size_of::<(u64, Value)>() == 224);
};

fn main() {
    std::hint::black_box(l1_map::L1Map::<u64, Value>::insert as *const ());
}
