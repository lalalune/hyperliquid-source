//! Protected data, replies and readers. Only sizes, offsets, alignment, niches and ownership are modeled; bodies of the
//! functions marked `inline(never)` are placeholders.
use indexmap::IndexMap;
use sampler::{ActionError, Address, Outcomes, Question};
use std::{
    any::Any,
    collections::{BTreeMap, VecDeque, btree_map, vec_deque},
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
    pub pad0: [u8; 0x90],
    /// +0x90
    pub markets: Markets,
    pub pad1: [u8; 0xd0],
    /// +0x1b0
    pub outcomes: Outcomes,
    pub pad2: [u8; 0x150],
    /// +0x398
    pub positions: L1Map<usize, Market>,
    pub pad3: [u8; 0x110],
    /// +0x4c8
    pub questions: IndexMap<u64, Question>,
    pub pad4: [u8; 0xe20],
    /// +0x1330
    pub books: Vec<Book>,
    pub pad5: [u8; 0x3480],
    /// +0x47c8
    pub sub_accounts: SubAccounts,
}
/// Offsets and sizes read from the node.
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Chain, markets) == 0x90 && offset_of!(Chain, outcomes) == 0x1b0);
    assert!(offset_of!(Outcomes, all) == 0x80 && offset_of!(Chain, positions) == 0x398);
    assert!(offset_of!(Chain, questions) == 0x4c8 && offset_of!(Chain, books) == 0x1330);
    assert!(offset_of!(Chain, sub_accounts) == 0x47c8 && size_of::<Book>() == 0x510);
    assert!(size_of::<Market>() == 0xa0 && size_of::<Entry>() == 0x28 && size_of::<Option<L1Map<Address, [u64; 2]>>>() == 0x20);
    assert!(size_of::<Portfolio>() == 0x68 && size_of::<Result<Option<Vec<SubAccount>>, ActionError>>() == 0x70);
    assert!(size_of::<Option<OutcomeReply>>() == 0x60 && size_of::<Limit>() == 0x30);
};

pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
type Entry = (Address, [u64; 2]);
pub enum Entries<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Ring(vec_deque::Iter<'a, (K, V)>),
}
impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Tree(i) => i.next(),
            Entries::Ring(i) => i.next().map(|e| (&e.0, &e.1)),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Ring(r) => r.binary_search_by(|e| e.0.cmp(key)).ok().and_then(|i| r.get(i)).map(|e| &e.1),
            L1Map::Tree(t) => t.get(key),
        }
    }
    #[inline]
    pub fn iter(&self) -> Entries<'_, K, V> {
        match self {
            L1Map::Ring(r) => Entries::Ring(r.iter()),
            L1Map::Tree(t) => Entries::Tree(t.iter()),
        }
    }
}
/// Placeholder of the constructor from pairs.
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(pairs: I) -> Self {
        L1Map::Ring(black_box(pairs).into_iter().collect())
    }
}

#[repr(C)]
pub struct Markets {
    pub pad: [u64; 3],
    pub all: Vec<[u64; 4]>,
    pub pad1: [u64; 3],
    pub classes: [u64; 1],
}
impl Markets {
    pub fn check(&self, market: usize) -> Result<(), ActionError> {
        if market >= self.all.len() || sampler::closed(&self.classes, market) {
            return Err(ActionError::BadMarket);
        }
        Ok(())
    }
}
/// 0xa0-byte row of a market.
#[repr(C)]
pub struct Market {
    pub head: [u64; 4],
    pub users: L1Map<Address, [u64; 2]>,
    pub rest: [u64; 12],
}

pub struct Book(pub [u64; 0xa2]);
pub struct SubAccounts(pub [u64; 8]);
pub struct SubRow(pub [u64; 8]);

/// 0x30-byte rate limit: the volume in hundredths, three counts and a stamp that the read ignores.
#[repr(C)]
pub struct Limit {
    pub volume: u64,
    pub used: u64,
    pub cap: u64,
    pub surplus: u64,
    pub stamp: [u32; 3],
}
#[repr(C)]
pub struct RateLimit {
    pub volume: f64,
    pub used: u64,
    pub cap: u64,
    pub surplus: u64,
}
/// 0x110-byte row.
pub struct SubAccount {
    pub name: String,
    pub rest: [u64; 31],
}
/// 0x50 bytes without a release. The leading option gives the reply its layout.
pub struct Summary {
    pub first: Option<u64>,
    pub rest: [u64; 8],
}
/// 0x38-byte row with a release that may unwind.
pub struct DexRow {
    pub name: String,
    pub owned: Box<dyn Any>,
    pub rest: [u64; 2],
}
#[repr(C)]
pub struct Portfolio {
    pub summary: Summary,
    pub rows: Vec<DexRow>,
}
#[repr(C)]
pub struct OutcomeReply {
    pub question: Option<sampler::Description>,
    pub id: u64,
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
    fn limit(chain: &Chain, user: &Address) -> Limit;
    fn find<'a>(map: &'a SubAccounts, user: &Address) -> Option<&'a Vec<SubRow>>;
    fn sub_account(chain: &Chain, row: &SubRow) -> SubAccount;
    fn position(market: usize, markets: &Markets, size: &[u64; 2]) -> [u64; 2];
}
#[inline(never)]
pub fn dex_row<F: Fn(u64) -> bool>(chain: &Chain, user: Address, book: &Book, keep: &F) -> DexRow {
    black_box((chain, &user, book, keep));
    assert!(black_box(true));
    black_box(None).unwrap()
}

/// Plain, so the row iterator is simplified here before it reaches the closure.
pub fn rows(users: &L1Map<Address, [u64; 2]>, market: &usize, markets: &Markets) -> L1Map<Address, [u64; 2]> {
    users.iter().map(|(user, size)| (*user, position(*market, markets, size))).collect()
}
