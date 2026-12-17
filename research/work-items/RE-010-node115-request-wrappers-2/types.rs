//! Layouts. Offsets and sizes are read from the code; names are chosen here.
use std::collections::{BTreeMap, BTreeSet};

pub type User = [u8; 20];
pub type Check = Result<(), Error>;
pub type Reply = Result<Resp, Error>;

/// 112 bytes. The owned variants make the drop glue large enough to stay a call.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    NotSigner = 0x2c,
    Halted = 0x108,
    Long(*const String) = 0x158,
    Class = 0x185,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Wide([u128; 7]) = 0,
    Done = 0xe,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Clock { date: i32, seconds: u32, nanos: u32 }
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Status { bytes: [u8; 20], flag: bool }
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Entry { pub clock: Clock, pub status: Status }

#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    pub clock: Clock,
    p1: [u8; 0x754],
    pub universe: [u64; 2],
    p2: [u8; 0x3ca],
    pub mode: u8,
    p3: [u8; 5],
    pub sets: [u64; 0x43],
    pub validators: BTreeSet<User>,
    p4: [u8; 0x2bb8],
    pub statuses: BTreeMap<User, Entry>,
    p5: [u8; 0x568],
    pub bridge: u64,
    p6: [u8; 0x39c],
    pub halted: bool,
}
// The class gate reads these two bytes inside `p1`.
impl std::ops::Deref for State {
    type Target = Classes;
    #[inline(always)]
    fn deref(&self) -> &Classes {
        unsafe { &*(self as *const State).cast() }
    }
}
#[repr(C)]
pub struct Classes { head: [u8; 0x7b8], pub portfolio: bool, pub unified: u8 }

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, clock) == 0x60 && at!(State, universe) == 0x7c0 && at!(State, mode) == 0xb9a);
    assert!(at!(State, sets) == 0xba0 && at!(State, validators) == 0xdb8 && at!(State, statuses) == 0x3988);
    assert!(at!(State, bridge) == 0x3f08 && at!(State, halted) == 0x42ac);
    assert!(size_of::<Error>() == 0x70 && size_of::<Reply>() == 0x80 && size_of::<Option<Entry>>() == 36);
};

#[repr(C)]
pub struct Account { head: [u64; 7], word: u32, pub class: u8 }
#[repr(C)]
pub struct Name(pub String);
#[repr(C)]
pub struct SubSpotTransfer { head: [u64; 6], pub sub: User, tail: [u64; 2] }
#[derive(Clone)]
#[repr(C)]
pub struct SignValidators { map: BTreeMap<User, u64>, word: u64, rest: [u64; 9] }

#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum Market { Perp(usize), Spot(usize) }
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key { Dex(usize), Market(Market), Token(usize), Outcome, Explicit(bool) }

/// Slicing to the length keeps the bound of a `Vec` clone. ThinLTO inlines this copy.
pub fn copy(s: &String) -> String {
    s[..s.len()].to_owned()
}
