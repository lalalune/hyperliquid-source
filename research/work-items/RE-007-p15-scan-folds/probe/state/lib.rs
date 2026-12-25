//! Upstream crate for the node 115 deficit scan (MIT, independently authored).
//! It holds the margin modules and UserState::margin_deficits (node 115 0x3beb390) as the
//! existing sources of src/clearinghouse and src/node115-risk-available-margin, included
//! unchanged by path, so the downstream fold calls margin_deficits directly. It also
//! instantiates Vec::push for (user, deficits) rows, so rustc shares that growth path with the
//! downstream fold, which then calls it through the GOT as node 115 does (0x64e8c98).
#![forbid(unsafe_code)]
#[path = "../../../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;
#[path = "../../../../../src/clearinghouse/src/margin_resolver.rs"]
pub mod margin_resolver;
#[path = "../../../../../src/clearinghouse/src/margin_user_state.rs"]
pub mod margin_user_state;
#[path = "../../../../../src/clearinghouse/src/position_summary.rs"]
pub mod position_summary;
#[path = "../../../../../src/node115-risk-available-margin/src/am.rs"]
pub mod am;

/// The 20-byte user key.
pub type User = [u8; 20];

/// Stand-in for the per-user state stored in the accounts map. am::UserState is 0x50 bytes;
/// node 115 strides the map entries by 0x98 with the user key at +0x80, so the stored value is
/// 0x78 bytes. The unmodelled 0x28 bytes are padding here (layout inferred, contents unknown).
#[repr(C)]
pub struct Account {
    pub state: am::UserState,
    pub rest: [u64; 5],
}

/// Appends one row: the user, then that user's deficits.
pub fn push_row(list: &mut Vec<(User, Vec<am::Deficit>)>, row: (User, Vec<am::Deficit>)) {
    list.push(row)
}

/// A 64-byte scan row: the user, an optional list of 16-byte items, two more words.
#[repr(C)]
pub struct Row2 {
    pub user: User,
    pub items: Option<Vec<[u64; 2]>>,
    pub rest: [u64; 2],
}

/// Appends one Row2.
pub fn push_row2(list: &mut Vec<Row2>, row: Row2) {
    list.push(row)
}

/// A 0x78-byte map value with a 48-byte field at +0x48 (stand-in of the observed layout).
#[repr(C)]
pub struct Acct {
    pub a: [u64; 8],
    pub n: std::num::NonZeroU64,
    pub f: [u64; 6],
}

/// The 0x50-byte result kept per user: a list of 72-byte items, a word, an optional word, four words.
#[repr(C)]
pub struct Res {
    pub items: Vec<[u64; 9]>,
    pub a: u64,
    pub b: Option<u64>,
    pub rest: [u64; 4],
}

/// A 0x68-byte scan row.
pub type Row = (User, Res);

/// Appends one Row.
pub fn push_row3(list: &mut Vec<Row>, row: Row) {
    list.push(row)
}

/// The node's small/large ordered map (foundation L1Map): a ring of rows in key order, or a tree;
/// the ring's capacity word is the discriminant (i64::MIN selects the tree).
pub enum L1Map<K, V> {
    Small(std::collections::VecDeque<(K, V)>),
    Large(std::collections::BTreeMap<K, V>),
}

/// A 0x38-byte scan row: the user and a map of 16-byte entries.
pub type Row4 = (User, L1Map<u64, u64>);

/// Appends one Row4.
pub fn push_row4(list: &mut Vec<Row4>, row: Row4) {
    list.push(row)
}

/// Borrowed rows of an L1Map in key order (as src/node115-base/src/l1_map.rs).
pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(std::collections::btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

/// A 0x78-byte map value that starts with an L1Map of 72-byte rows (stand-in of the observed layout).
#[repr(C)]
pub struct Held {
    pub m: L1Map<u64, [u64; 8]>,
    pub rest: [u64; 11],
}

/// A 0x30-byte scan row: the user and a list of 72-byte items.
pub type Row5 = (User, Vec<[u64; 9]>);

/// Appends one Row5.
pub fn push_row5(list: &mut Vec<Row5>, row: Row5) {
    list.push(row)
}

/// A 24-byte map entry value whose first word is an optional nonzero amount.
#[repr(C)]
pub struct Lot {
    pub a: Option<std::num::NonZeroU64>,
    pub b: u64,
    pub c: u64,
}

/// A 0x50-byte map value that starts with an L1Map<u64, Lot> (stand-in of the observed layout).
#[repr(C)]
pub struct Lots {
    pub m: L1Map<u64, Lot>,
    pub rest: [u64; 6],
}

/// A 40-byte scan row: the user, a captured word and the nonzero amount.
#[repr(C)]
pub struct Row6 {
    pub user: User,
    pub x: u64,
    pub a: std::num::NonZeroU64,
}

/// Appends one Row6.
pub fn push_row6(list: &mut Vec<Row6>, row: Row6) {
    list.push(row)
}
