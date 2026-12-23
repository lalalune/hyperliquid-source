//! Protected data and replies. Only sizes, offsets, alignment and ownership are modeled; the readers are placeholders.
use sampler::{Address, Map};
use std::{hint::black_box, sync::LazyLock};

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
    pub pad0: [u8; 0x1330],
    /// +0x1330
    pub dexs: Vec<Dex>,
    /// +0x1348
    pub builders: [u64; 8],
    pub pad1: [u8; 0x200],
    /// +0x1588
    pub vaults: Map<Address, [u64; 23]>,
    pub pad2: [u8; 0x480],
    /// +0x1a28
    pub votes: Map<Address, [u64; 17]>,
}
pub struct Dex(pub [u64; 162]);

pub struct Status {
    pub special: Option<Vec<String>>,
    pub time: u64,
}
#[repr(C)]
pub struct Agent {
    pub head: [u64; 2],
    pub name: String,
    pub rest: [u64; 3],
}
#[repr(C)]
pub struct VaultRow {
    pub name: String,
    pub rest: [u64; 3],
}

macro_rules! readers {
    ($(fn $name:ident$(<$g:ident>)?($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(#[inline(never)]
        pub fn $name$(<$g>)?($($a: $t),*) -> $r {
            black_box(($($a,)*));
            assert!(black_box(true));
            black_box(None).unwrap()
        })*
    };
}
readers! {
    fn delegations(chain: &Chain, user: &Address) -> Vec<[u64; 5]>;
    fn status(chain: &Chain) -> Status;
    fn agents(chain: &Chain, user: &Address) -> Vec<Agent>;
    fn star_rows(rows: (std::slice::Iter<'_, Dex>, &Address)) -> Map<String, u16>;
    fn vault_rows<I>(rows: (I, &Address)) -> Vec<VaultRow>;
    fn equity_rows<I>(rows: (I, &Address, &Chain)) -> Vec<[u64; 5]>;
    fn vote_rows<I>(rows: (I, &Address)) -> Vec<[u64; 6]>;
}
