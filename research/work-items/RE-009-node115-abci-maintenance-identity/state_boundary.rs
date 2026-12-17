#![forbid(unsafe_code)]
//! ABI models only. Unobserved bytes and the decoder remain opaque.
use std::hint::black_box;
#[repr(C)]
pub struct Candidate {
    pub dir: String,
    pub height: u64,
}
#[repr(C)]
pub struct Config {
    pub home: String,
    pub other: std::collections::BTreeMap<String, String>,
}
#[repr(C)]
pub struct Primary {
    pub opaque: [u64; 13],
    pub round: u64,
    pub tail: [u64; 28],
}
#[repr(C)]
pub struct Secondary {
    pub opaque: [u64; 4],
    pub round: u64,
}
#[repr(C)]
pub struct State {
    pub prefix: [u64; 2],
    pub loaded: u64,
    pub sequence: u64,
    pub mirror: u64,
    pub height: u64,
    pub round: u64,
    pub opaque: [u64; (0xd88 - 0x38) / 8],
    pub primary: Primary,
    pub secondary: Secondary,
    pub middle: [u64; (0x10e8 - 0xf00) / 8],
    pub freeze: u64,
    pub rest: [u64; (0x39b0 - 0x10f0) / 8],
    pub status: u8,
    pub more: [u8; 0x3e28 - 0x39b1],
    pub a: u16,
    pub spare: [u8; 0x3ee0 - 0x3e2a],
    pub b: u16,
    pub later: [u8; 0x40c0 - 0x3ee2],
    pub end: [u64; (0x42c8 - 0x40c0) / 8],
}
impl Drop for State {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
pub fn init() -> String {
    std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}
#[inline(never)]
pub fn load(path: &str, entry: Candidate, cfg: Config) -> anyhow::Result<Box<State>> {
    black_box((path, entry, cfg));
    Err(anyhow::anyhow!("opaque checkpoint decoder"))
}
#[inline(never)]
pub fn finish(p: &mut Primary) {
    black_box(p);
}
#[inline(never)]
pub fn last(p: &mut [u64; (0x42c8 - 0x40c0) / 8]) {
    black_box(p);
}
