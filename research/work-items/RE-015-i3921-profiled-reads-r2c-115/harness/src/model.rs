//! Protected data and replies. Only sizes, offsets, alignment, niches and ownership are modeled.
use sampler::{ActionError, Address, Auction, AuctionStatus, Map, Summary, Time, Tokens};
use std::{collections::BTreeSet, hint::black_box, sync::LazyLock};

pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct Chain {
    pub pad0: [u8; 0x60],
    /// +0x60
    pub time: Time,
    pub pad1: [u8; 0x24],
    /// +0x90
    pub tokens: Tokens,
    pub pad2: [u8; 0x1330 - 0x90 - 188 * 8],
    /// +0x1330
    pub dexs: Vec<Dex>,
    pub pad3: [u8; 0x13f8 - 0x1348],
    /// +0x13f8
    pub vaults: Index,
    pub pad4: [u8; 0x4450 - 0x13f8 - 0x40],
    /// +0x4450
    pub pairs: Option<Pairs>,
    pub pad5: [u8; 0x4630 - 0x4450 - size_of::<Option<Pairs>>()],
    /// +0x4630
    pub contexts: Vec<Context>,
    pub pad6: [u8; 0x4b88 - 0x4648],
    /// +0x4b88
    pub agents: Map<Address, Allowance>,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Chain, tokens) == 0x90 && offset_of!(Chain, dexs) == 0x1330 && offset_of!(Chain, vaults) == 0x13f8);
    assert!(offset_of!(Chain, pairs) == 0x4450 && offset_of!(Chain, contexts) == 0x4630 && offset_of!(Chain, agents) == 0x4b88);
    assert!(size_of::<Dex>() == 0x510 && size_of::<Option<Summary>>() == 0x110 && size_of::<PairRow>() == 0x50);
    assert!(size_of::<Allowance>() == 0x20 && size_of::<Request>() == 0x30 && size_of::<Result<String, ActionError>>() == 0x70);
};
pub struct Index(pub [u64; 8]);
#[repr(C)]
pub struct Vault {
    pub head: [u64; 16],
    /// +0x80
    pub followers: Map<Address, u64>,
}
pub use sampler::Row as Dex;
#[repr(C)]
pub struct Context {
    pub head: [u64; 3],
    pub inner: [u64; 61],
}
#[derive(Clone)]
pub struct Allowance {
    /// A set: the nodes that the clone helper 0x245e760 allocates have eleven 20-byte keys and no room for values.
    pub users: BTreeSet<Address>,
    pub total: u64,
}
pub struct Pairs {
    pub rows: Vec<PairRow>,
}
#[derive(Clone, Copy)]
pub enum Side {
    A([u8; 4]),
    B([u8; 4]),
}
pub enum SideName {
    A([u8; 4]),
    B([u8; 4]),
}
#[repr(C)]
pub struct PairRow {
    pub auction: Auction,
    pub first: Side,
    /// +0x45
    pub second: Side,
    pub rest: [u8; 6],
}
pub struct PairReply {
    pub sides: Vec<SideName>,
    pub auctions: Vec<AuctionStatus>,
}
pub struct Summaries {
    pub rows: Vec<Option<Summary>>,
}
#[derive(Clone)]
pub struct Request {
    pub name: String,
    pub user: Address,
    pub code: u32,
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
    fn vault<'a>(vaults: &'a Index, user: &Address) -> Option<&'a Vault>;
}

impl Chain {
    #[inline]
    pub fn allowance(&self, user: Address) -> Option<&Allowance> {
        self.agents.get(&user)
    }
}
impl From<Side> for SideName {
    fn from(side: Side) -> Self {
        match side {
            Side::A(x) => Self::A(x),
            Side::B(x) => Self::B(x),
        }
    }
}
