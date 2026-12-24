//! Protected data, queries and replies. Only sizes, offsets, alignment and ownership are modeled.
pub use sampler::ActionError;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    sync::LazyLock,
};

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
    pub head: [u64; 0x266],
    pub dexes: sampler::Dexes,
}
pub use sampler::{L1Map, PerpDex};

pub type Address = [u8; 20];
pub type Reply<T> = Result<T, ActionError>;

/// Query by DEX name and user, 0x30 bytes.
pub struct DexUser {
    pub dex: String,
    pub user: Address,
}
/// Query by DEX name and margin table, 0x20 bytes.
pub struct DexTable {
    pub dex: String,
    pub table: u32,
}

/// Released in the order of 0x29f4cd0: words 0, 3, 9 and 6.
pub struct Annotation {
    pub first: String,
    pub second: String,
    pub third: Option<String>,
    pub list: Vec<String>,
}
/// Released as in 0x29ef6b0: 0x40-byte rows with a string at +0x10, then a ring or tree of 0x38-byte entries.
pub struct Meta {
    pub rows: Vec<MetaRow>,
    pub tables: L1Map<u32, MarginTable>,
    pub last: u64,
}
#[repr(C)]
pub struct MetaRow {
    pub head: [u64; 2],
    pub name: String,
    pub rest: [u64; 3],
}
pub struct SubAccount {
    pub name: String,
    pub rest: [u64; 40],
}
pub struct OpenOrder {
    pub coin: String,
    pub rest: [u64; 8],
}
pub struct Position {
    pub head: [u64; 4],
    pub coin: String,
    pub rest: [u64; 11],
}
/// The tail makes the row vector a 0x80-byte reply.
pub struct ClearinghouseState {
    pub positions: Vec<Position>,
    pub rest: [u64; 11],
}
pub struct MarginTable {
    pub description: String,
    pub tiers: Vec<[u64; 2]>,
}

macro_rules! readers {
    ($($name:ident: $q:ty => $t:ty;)*) => {$(
        #[inline(never)]
        pub fn $name(query: $q, chain: &Chain) -> Reply<$t> {
            black_box((query, chain));
            assert!(black_box(true));
            black_box(None).unwrap()
        }
    )*};
}
readers! {
    annotation: String => Option<Annotation>;
    meta: String => Meta;
    sub_accounts: DexUser => Option<Vec<SubAccount>>;
    open_orders: DexUser => Vec<OpenOrder>;
    clearinghouse_state: DexUser => ClearinghouseState;
    margin_table: DexTable => Reply<MarginTable>;
}

/// Sizes and offsets read from the node.
const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<State>() == 0x470 && offset_of!(State, chain) == 0x450);
    assert!(size_of::<DexUser>() == 0x30 && size_of::<DexTable>() == 0x20);
    assert!(size_of::<MetaRow>() == 0x40 && size_of::<(u32, MarginTable)>() == 0x38);
    assert!(size_of::<ActionError>() == 0x70 && align_of::<ActionError>() == 16);
    assert!(size_of::<Reply<Option<DexLimits>>>() == 0x70 && size_of::<Reply<Option<Annotation>>>() == 0x70);
    assert!(size_of::<Reply<Meta>>() == 0x70 && size_of::<Reply<Option<Vec<SubAccount>>>>() == 0x70);
    assert!(size_of::<Reply<Vec<OpenOrder>>>() == 0x70 && size_of::<Reply<ClearinghouseState>>() == 0x80);
    assert!(size_of::<Reply<Reply<MarginTable>>>() == 0x80);
};

/// perpDexLimits reply: caps by coin and three amounts (two in millionths).
pub struct DexLimits {
    pub coin_to_oi_cap: L1Map<String, u64>,
    pub total_oi_cap: f64,
    pub oi_sz_cap_per_perp: f64,
    pub max_transfer_ntl: f64,
}
#[inline(never)]
pub fn dex_limits(query: String, chain: &Chain) -> Reply<Option<DexLimits>> {
    let query = std::convert::identity(query);
    let dex = match chain.dexes.perp_dex(&query) {
        Ok(d) => d,
        Err(e) => return Err(e),
    };
    let limits = match &dex.limits {
        Some(l) => Some(DexLimits {
            coin_to_oi_cap: l.caps.map.iter().map(|(a, c)| (dex.coin(*a), *c)).collect(),
            total_oi_cap: l.total_oi_cap as f64 / 1e6,
            oi_sz_cap_per_perp: l.oi_sz_cap_per_perp as f64,
            max_transfer_ntl: l.max_transfer_ntl as f64 / 1e6,
        }),
        None => None,
    };
    Ok(limits)
}
