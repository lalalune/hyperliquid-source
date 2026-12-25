//! States behind the profiled reader-writer lock.
/// 0x28-byte state that is present or absent as a whole.
pub struct Loaded {
    pub bytes: Vec<u8>,
    pub rest: [u64; 2],
}
/// 0x470-byte state of the control: the chain box sits at +0x450.
#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct Chain {
    pub head: [u64; 5],
    pub count: u64,
    pub rest: [u64; 4],
}
