#[repr(C)]
pub struct Value {
    time: u64,
    set: std::collections::BTreeSet<u8>,
    words: [u64; 3],
    flag: bool,
}

use std::sync::Arc;
pub struct Handle {
    pub a: Arc<u64>,
    pub b: Arc<String>,
    pub c: [u64; 3],
}
pub struct Buffers {
    pub a: std::collections::VecDeque<[u64; 4]>,
    pub b: Vec<[u64; 3]>,
    pub c: [u64; 3],
}
pub struct Record {
    pub a: Handle,
    pub b: Vec<String>,
    pub c: Vec<String>,
    pub d: Buffers,
}

const _: () = {
    assert!(std::mem::size_of::<(u64, Record)>() == 176);
    assert!(std::mem::size_of::<([u8; 32], Value)>() == 96);
    assert!(std::mem::offset_of!(Value, set) == 8);
    assert!(std::mem::offset_of!(Value, flag) == 56);
};
