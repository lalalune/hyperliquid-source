use std::collections::BTreeMap;
pub const LIMIT: u64 = u64::MAX / 20;
pub type Key = [u8; 20];
pub type Check = Result<(), Error>;
pub type Reply = Result<Resp, Error>;

#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Mode = 0x91,
    NotValidator = 0x99,
    Amount(u64) = 0x154,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Wide([u128; 7]) = 0,
    Text(String) = 9,
    Flag(u8) = 0xa,
    Triple([u64; 3]) = 0xc,
    Done = 0xe,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Clock { pub date: i32, pub seconds: u32, pub nanos: u32 }
#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    pub clock: Clock,
    p1: [u8; 0xb2e],
    pub mode: u8,
    p2: [u8; 5],
    pub sets: u64,
    p3: [u8; 0x1e0],
    pub staking: u64,
    p4: [u8; 0x3178],
    pub bridge: u64,
    p5: [u8; 0x190],
    pub links: u64,
}
const _: () = {
    use std::mem::offset_of as o;
    assert!(o!(State, clock) == 0x60 && o!(State, mode) == 0xb9a && o!(State, sets) == 0xba0);
    assert!(o!(State, staking) == 0xd88 && o!(State, bridge) == 0x3f08 && o!(State, links) == 0x40a0);
    assert!(size_of::<Error>() == 0x70 && size_of::<Reply>() == 0x80);
};

#[repr(C)] pub struct Reserve { pub amount: u64, pub rest: [u64; 4] }
pub struct Global(pub [u64; 30]);
#[repr(C)] pub struct Distribute { pub amount: u64, pub key: Key }
#[repr(C)] pub struct Delegate { head: [u64; 4], pub amount: u64, pad: u64, pub key: Key, flag: u8, pub undelegate: bool }
#[repr(C)] pub struct GovVote { head: [u64; 4], pub hash: [u8; 32], tail: [u8; 9], pub vote: u8 }
#[repr(C)] pub struct Link { head: [u64; 5], pub key: Key, pad: u8, pub finish: bool }
#[repr(C)] pub struct Pair(pub Key, pub Key);
#[derive(Clone)]
#[repr(C)] pub struct Finalized { pub map: BTreeMap<Key, u64>, pub nonce: u64 }
#[repr(C)] pub struct Stream { pub name: String }
/// `len` carries the Vec bound that `as_str` drops.
pub fn copy(s: &String) -> String { s[..s.len()].to_owned() }
