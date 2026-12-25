//! Protected data and replies. Only sizes, offsets, alignment and ownership are modeled; the readers are placeholders.
use sampler::Address;
use std::{hint::black_box, sync::{Arc, LazyLock}};

/// Forced after a read that waited and held for more than three seconds. Its own module makes it its own codegen unit.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// 0x470-byte state: the chain box sits at +0x450.
#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct Chain {
    pub pad0: [u8; 0x7b8],
    /// +0x7b8
    pub unified_default: bool,
    /// +0x7b9
    pub unified_all: bool,
    pub pad1: [u8; 0x1000],
}
/// The 8-byte state read by 0x2a59e90.
pub struct Shared(pub Arc<sampler::Tables>);

#[derive(Clone, Copy)]
pub enum Abstraction {
    A,
    B,
    C,
    D,
}
#[repr(C)]
pub struct Account {
    pub head: [u32; 15],
    /// +0x3c
    pub abstraction: Option<Abstraction>,
}
/// 21 bytes without a release.
pub enum Role {
    One,
    Two(Address),
    Three,
    Four(Address),
}
/// 0x120-byte reply with four plain vectors.
#[repr(C)]
pub struct Fees {
    pub head: [u64; 8],
    pub first: Vec<[u64; 4]>,
    pub second: Vec<[u64; 5]>,
    pub third: Vec<[u64; 2]>,
    pub fourth: Vec<[u64; 2]>,
    pub tail: [u64; 16],
}
/// 0x40-byte request, taken by value.
#[repr(C)]
pub struct Request {
    pub name: String,
    pub destination: Destination,
    pub flag: bool,
}
#[repr(C)]
pub struct Destination {
    pub place: Place,
    pub rest: u64,
}
pub enum Place {
    First,
    Second,
    Named(String),
}

macro_rules! readers {
    ($(fn $name:ident$(<$g:lifetime>)?($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(#[inline(never)]
        pub fn $name$(<$g>)?($($a: $t),*) -> $r {
            black_box(($($a,)*));
            assert!(black_box(true));
            black_box(None).unwrap()
        })*
    };
}
readers! {
    fn role(chain: &Chain, user: &Address) -> Role;
    fn account<'a>(chain: &'a Chain, user: &Address) -> &'a Account;
    fn write(destination: Destination, chain: &Chain, name: &str, flag: bool) -> ();
}

/// Placeholder that keeps no reference to its first argument; generic, so it is instantiated beside the closures.
#[inline(never)]
pub fn fees<C>(user: &Address, chain: &C) -> Fees {
    let index = black_box(3usize);
    black_box((chain as *const C as usize, user[index], user[index / 2]));
    assert!(black_box(true));
    black_box(None).unwrap()
}
