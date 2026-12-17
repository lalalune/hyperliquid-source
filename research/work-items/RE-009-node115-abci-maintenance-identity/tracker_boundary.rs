#![forbid(unsafe_code)]
use std::collections::BTreeSet;
use std::hint::black_box;
pub type Digest = [u8; 32];
pub type Address = [u8; 20];
pub type Block = [u64; 9];
pub type Sig = [u8; 65];
#[repr(u16, align(16))]
pub enum Status {
    Message {
        key: Address,
        desc: Address,
        digest: Digest,
        detail: Vec<u8>,
    } = 0,
    Missing = 0x95,
    Nested(Vec<Status>) = 0x1a1,
}
#[repr(C)]
pub struct Message<'a> {
    pub block: &'a Block,
    pub height: u64,
    pub digest: Digest,
    pub sig: Sig,
}
#[repr(C)]
pub struct Tracker {
    pub prefix: [u64; 12],
    pub pending: [u64; 4],
    pub watermark: u64,
    pub other: u64,
    pub sealed: bool,
    pub marker: Option<Digest>,
}
#[repr(C)]
pub struct Keys {
    pub meta: [u64; 6],
    pub tree: BTreeSet<Address>,
}
#[repr(C)]
pub struct Ctx {
    pub prefix: [u64; 11],
    pub word: u64,
}
#[repr(C)]
pub struct Limits {
    pub prefix: [u64; 2],
    pub height: u64,
    pub gap: [u64; 9],
    pub clock: [u64; 2],
}
#[inline(never)]
pub fn predicate(k: &Keys, flag: u32, s: &Sig) -> bool {
    black_box((k, flag, s));
    false
}
#[inline(never)]
pub fn recover(k: &Keys, s: &Sig) -> Option<Address> {
    black_box((k, s));
    None
}
#[inline(never)]
pub fn check(c: &Ctx, s: &Sig, word: u64) -> Result<Digest, Status> {
    black_box((c, s, word));
    Err(Status::Missing)
}
#[inline(never)]
#[track_caller]
pub fn report(code: u32) {
    black_box((code, std::panic::Location::caller()));
}

pub fn init() -> String {
    std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}
