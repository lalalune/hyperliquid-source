//! Protected data and replies. Only sizes, offsets, alignment, niches and ownership are modeled; the readers are placeholders.
use sampler::{Address, Auction, Time, Tokens};
use std::{any::Any, cell::UnsafeCell, hint::black_box, sync::Arc, sync::LazyLock};

/// Forced after a read that waited and held for more than three seconds. Its own module makes it its own codegen unit.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// 0x470-byte state: the chain box sits at +0x450.
#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
/// 0x38-byte state of the outgoing links.
pub struct Links(pub [u64; 7]);

#[repr(C)]
pub struct Chain {
    pub pad0: [u8; 0x60],
    /// +0x60
    pub time: Time,
    pub pad1: [u8; 0x24],
    /// +0x90
    pub tokens: Tokens,
    pub pad2: [u8; 0x3f40],
    /// +0x45b0
    pub first_auction: Auction,
    /// +0x45f0
    pub second_auction: Auction,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Chain, tokens) == 0x90 && offset_of!(Chain, first_auction) == 0x45b0);
    assert!(offset_of!(Chain, second_auction) == 0x45f0);
    assert!(size_of::<Query>() == 0x220 && size_of::<Outcome>() == 0xa0 && size_of::<Info>() == 0x248);
};

#[derive(Clone, Copy)]
pub enum Kind {
    First,
    Neither,
    Second,
}

/// Five strings, an optional string and a name: the fields that 0x29f2e20 releases.
pub struct Strings {
    pub five: (String, String, String, String, String),
    pub optional: Option<String>,
    pub name: String,
    pub rest: [u64; 3],
}
/// The tag of the reply is the word at +0xc0, not the capacity of a string; the cell only hides those niches.
#[repr(C)]
pub struct Texts {
    pub strings: UnsafeCell<Strings>,
    pub kind: Bit,
    pub rest: [u32; 5],
}
#[repr(u32)]
#[derive(Clone, Copy)]
pub enum Bit {
    A,
    B,
}
/// Two values without a release besides the one with it.
pub enum Found {
    One(Texts),
    Absent,
    Other,
}

/// 0x248-byte reply with a release that may unwind.
pub struct Info {
    pub lists: (Vec<u64>, Vec<u64>, String),
    pub owned: Box<dyn Any>,
    pub rest: [u64; 62],
}

/// 0x220-byte, 16-byte aligned query, taken by the reader.
pub struct Query {
    pub opaque: [u128; 30],
    pub name: String,
    pub list: Vec<u64>,
    pub owned: Box<dyn Any>,
}
/// 0xa0-byte, 16-byte aligned reply: the first word is 2 above the niche for a failure, whose payload starts at +0x10.
pub enum Outcome {
    Done(Body),
    Failed(Fault),
}
pub enum Head {
    Text(String),
    First,
    Second,
}
#[repr(C)]
pub struct Body {
    pub head: Head,
    pub owned: Box<dyn Any>,
    pub list: Vec<u64>,
    pub rest: [u128; 6],
}
#[repr(C)]
pub struct Fault {
    pub opaque: u128,
    pub text: String,
    pub owned: Box<dyn Any>,
}

macro_rules! readers {
    ($(fn $name:ident($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(#[inline(never)]
        pub fn $name($($a: $t),*) -> $r {
            black_box(($($a,)*));
            assert!(black_box(true));
            black_box(None).unwrap()
        })*
    };
}
readers! {
    fn texts(name: &Address, full: bool, chain: &Chain) -> Found;
    fn encode(kind: &u64, zero: u64, data: *const u8, length: usize) -> Vec<u8>;
    fn push(links: &Links, to: &Address, frame: Arc<Vec<u8>>) -> ();
}
#[inline(never)]
pub fn info<F: Fn(u64) -> bool>(chain: &Chain, user: &Address, keep: &F) -> Info {
    black_box((chain, user, keep));
    assert!(black_box(true));
    black_box(None).unwrap()
}
