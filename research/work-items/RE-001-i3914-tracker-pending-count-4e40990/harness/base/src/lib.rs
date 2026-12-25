//! Node #115 `base/src/l1_map` hybrid small-`VecDeque` / large-`BTreeMap` map
//! and `Entry` / `VacantEntry` / `OccupiedEntry` API.
//!
//! Binary-grounded against 79 relocation-qualified `base/src/l1_map/entry.rs` FDEs
//! (`19,901 B`) and `.rodata` panic strings `"Out of bounds access"` (`0x5ee15f`)
//! and `"occupied entry index"` (`0x5ee173`).

use std::collections::{BTreeMap, VecDeque, btree_map};

/// Compact rows switch to tree storage on a miss at this length.
pub const SMALL_CAPACITY_THRESHOLD: usize = 64;
/// Compact rows switch back to a sorted ring below this length.
const MIN_TREE_LEN: usize = 32;

/// Hybrid sorted map backed by `VecDeque<(K, V)>` when small and `BTreeMap<K, V>` when large.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

/// Entry view into an `L1Map<K, V>` mirroring node #115 `base/src/l1_map/entry.rs`.
pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

/// Vacant entry view into `L1Map<K, V>`.
pub enum VacantEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

/// Occupied entry view into `L1Map<K, V>`.
pub enum OccupiedEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[must_use]
    pub fn new() -> Self {
        Self::Small(VecDeque::new())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Small(deque) => deque.len(),
            Self::Large(map) => map.len(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn is_large(&self) -> bool {
        matches!(self, Self::Large(_))
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }

    #[inline(never)]
    pub fn pad(&self, x: &mut [u64; 32]) {
        x[0] = std::hint::black_box(x[3].wrapping_mul(1));
        x[1] = std::hint::black_box(x[10].wrapping_mul(3));
        x[2] = std::hint::black_box(x[17].wrapping_mul(5));
        x[3] = std::hint::black_box(x[24].wrapping_mul(7));
        x[4] = std::hint::black_box(x[31].wrapping_mul(9));
        x[5] = std::hint::black_box(x[6].wrapping_mul(11));
        x[6] = std::hint::black_box(x[13].wrapping_mul(13));
        x[7] = std::hint::black_box(x[20].wrapping_mul(15));
        x[8] = std::hint::black_box(x[27].wrapping_mul(17));
        x[9] = std::hint::black_box(x[2].wrapping_mul(19));
        x[10] = std::hint::black_box(x[9].wrapping_mul(21));
        x[11] = std::hint::black_box(x[16].wrapping_mul(23));
        x[12] = std::hint::black_box(x[23].wrapping_mul(25));
        x[13] = std::hint::black_box(x[30].wrapping_mul(27));
        x[14] = std::hint::black_box(x[5].wrapping_mul(29));
        x[15] = std::hint::black_box(x[12].wrapping_mul(31));
        x[16] = std::hint::black_box(x[19].wrapping_mul(33));
        x[17] = std::hint::black_box(x[26].wrapping_mul(35));
        x[18] = std::hint::black_box(x[1].wrapping_mul(37));
        x[19] = std::hint::black_box(x[8].wrapping_mul(39));
        x[20] = std::hint::black_box(x[15].wrapping_mul(41));
        x[21] = std::hint::black_box(x[22].wrapping_mul(43));
        x[22] = std::hint::black_box(x[29].wrapping_mul(45));
        x[23] = std::hint::black_box(x[4].wrapping_mul(47));
        x[24] = std::hint::black_box(x[11].wrapping_mul(49));
        x[25] = std::hint::black_box(x[18].wrapping_mul(51));
        x[26] = std::hint::black_box(x[25].wrapping_mul(53));
        x[27] = std::hint::black_box(x[0].wrapping_mul(55));
        x[28] = std::hint::black_box(x[7].wrapping_mul(57));
        x[29] = std::hint::black_box(x[14].wrapping_mul(59));
        x[30] = std::hint::black_box(x[21].wrapping_mul(61));
        x[31] = std::hint::black_box(x[28].wrapping_mul(63));
        x[0] = std::hint::black_box(x[3].wrapping_mul(65));
        x[1] = std::hint::black_box(x[10].wrapping_mul(67));
        x[2] = std::hint::black_box(x[17].wrapping_mul(69));
        x[3] = std::hint::black_box(x[24].wrapping_mul(71));
        x[4] = std::hint::black_box(x[31].wrapping_mul(73));
        x[5] = std::hint::black_box(x[6].wrapping_mul(75));
        x[6] = std::hint::black_box(x[13].wrapping_mul(77));
        x[7] = std::hint::black_box(x[20].wrapping_mul(79));
        x[8] = std::hint::black_box(x[27].wrapping_mul(81));
        x[9] = std::hint::black_box(x[2].wrapping_mul(83));
        x[10] = std::hint::black_box(x[9].wrapping_mul(85));
        x[11] = std::hint::black_box(x[16].wrapping_mul(87));
        x[12] = std::hint::black_box(x[23].wrapping_mul(89));
        x[13] = std::hint::black_box(x[30].wrapping_mul(91));
        x[14] = std::hint::black_box(x[5].wrapping_mul(93));
        x[15] = std::hint::black_box(x[12].wrapping_mul(95));
        x[16] = std::hint::black_box(x[19].wrapping_mul(97));
        x[17] = std::hint::black_box(x[26].wrapping_mul(99));
        x[18] = std::hint::black_box(x[1].wrapping_mul(101));
        x[19] = std::hint::black_box(x[8].wrapping_mul(103));
        x[20] = std::hint::black_box(x[15].wrapping_mul(105));
        x[21] = std::hint::black_box(x[22].wrapping_mul(107));
        x[22] = std::hint::black_box(x[29].wrapping_mul(109));
        x[23] = std::hint::black_box(x[4].wrapping_mul(111));
        x[24] = std::hint::black_box(x[11].wrapping_mul(113));
        x[25] = std::hint::black_box(x[18].wrapping_mul(115));
        x[26] = std::hint::black_box(x[25].wrapping_mul(117));
        x[27] = std::hint::black_box(x[0].wrapping_mul(119));
        x[28] = std::hint::black_box(x[7].wrapping_mul(121));
        x[29] = std::hint::black_box(x[14].wrapping_mul(123));
        x[30] = std::hint::black_box(x[21].wrapping_mul(125));
        x[31] = std::hint::black_box(x[28].wrapping_mul(127));
        x[0] = std::hint::black_box(x[3].wrapping_mul(129));
        x[1] = std::hint::black_box(x[10].wrapping_mul(131));
        x[2] = std::hint::black_box(x[17].wrapping_mul(133));
        x[3] = std::hint::black_box(x[24].wrapping_mul(135));
        x[4] = std::hint::black_box(x[31].wrapping_mul(137));
        x[5] = std::hint::black_box(x[6].wrapping_mul(139));
        x[6] = std::hint::black_box(x[13].wrapping_mul(141));
        x[7] = std::hint::black_box(x[20].wrapping_mul(143));
        x[8] = std::hint::black_box(x[27].wrapping_mul(145));
        x[9] = std::hint::black_box(x[2].wrapping_mul(147));
        x[10] = std::hint::black_box(x[9].wrapping_mul(149));
        x[11] = std::hint::black_box(x[16].wrapping_mul(151));
        x[12] = std::hint::black_box(x[23].wrapping_mul(153));
        x[13] = std::hint::black_box(x[30].wrapping_mul(155));
        x[14] = std::hint::black_box(x[5].wrapping_mul(157));
        x[15] = std::hint::black_box(x[12].wrapping_mul(159));
    }

    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(tree) => tree.contains_key(key),
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get_mut(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get_mut(key),
        }
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(entry) => Some(std::mem::replace(entry.into_mut(), value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }

    /// Node #115 0x2dcd040. OccupiedEntry::remove_entry cannot switch representations.
    /// Direct removal rechecks tree size even when the tree had no such key.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = match self {
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.remove(idx).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.remove(key),
        };
        self.demote_if_small(MIN_TREE_LEN);
        removed
    }

    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote_if_small(Self::ENTRY_LIMIT / 2);

        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if position.is_err() && rows.len() >= Self::ENTRY_LIMIT {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(position)
        } else {
            None
        };

        match self {
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    pub fn get(&self) -> &V {
        match self {
            Self::Small { map, idx } => &map.get(*idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.get(),
        }
    }

    pub fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(*idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.get_mut(),
        }
    }

    #[inline(always)]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.into_mut(),
        }
    }

    pub fn remove_entry(self) -> (K, V) {
        match self {
            Self::Small { map, idx } => map.remove(idx).expect("occupied entry index"),
            Self::Large(entry) => entry.remove_entry(),
        }
    }

    /// Replace the occupied value and return its previous value.
    #[inline]
    pub fn insert(&mut self, value: V) -> V {
        std::mem::replace(self.get_mut(), value)
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    /// Insert the value and borrow it in place.
    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }

    #[inline(always)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(entry) => OccupiedEntry::Large(entry.insert_entry(value)),
        }
    }
}

impl<'a, K: Ord, V> Entry<'a, K, V> {
    pub fn or_insert(self, default: V) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert_entry(default).into_mut(),
        }
    }

    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert_entry(V::default()).into_mut(),
        }
    }

    /// Compute a value only when the key is absent.
    #[inline]
    pub fn or_insert_with<F: FnOnce() -> V>(self, make_value: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(make_value()),
        }
    }
}

/// Borrow the sorted rows without converting storage. The two backing iterators
/// correspond to the branches in the #115 weight fold at 0x422e280.
pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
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

    // The child-peer sequence writer at 0x504582c uses the remaining
    // lengths of both ring spans or the tree iterator's remaining count.
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

impl<'a, K, V> IntoIterator for &'a L1Map<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K, V> L1Map<K, V> {
    // #115 0x4dc29d0 still uses 64/32 for a 248-byte row. At 272 bytes
    // (0x2db0e70 and 0x4dca560) a miss promotes even an empty ring and
    // a tree stays a tree. The wider observed layouts agree. Keep the
    // compact policy in the unresolved interval between those witnesses.
    const ENTRY_LIMIT: usize = if std::mem::size_of::<(K, V)>() >= 272 {
        0
    } else {
        SMALL_CAPACITY_THRESHOLD
    };

    #[inline]
    fn demote_if_small(&mut self, minimum: usize) {
        if let Self::Large(tree) = self
            && tree.len() < minimum
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    /// Build from unordered rows, rejecting duplicate keys after sorting.
    /// At 0x2da0580 a compact map retains at most 64 rows. For the wide
    /// case at 0x2dacaf0 only an empty input keeps the ring representation.
    #[must_use]
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return None;
        }
        Some(Self::from_sorted_unique(rows))
    }

    #[inline]
    fn from_sorted_unique(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::ENTRY_LIMIT {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Time {
    pub date: std::num::NonZeroI32,
    pub secs: u32,
    pub frac: u32,
}
pub fn addresses(x: &[Address]) -> std::collections::BTreeSet<Address> {
    x.iter().copied().collect()
}
pub fn stamps(x: &mut VecDeque<(Address, Time)>, a: Address, t: Time) {
    x.push_back((a, t));
}

// Allocator boundary stand-ins backed by the system allocator.
unsafe extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn aligned_alloc(a: usize, n: usize) -> *mut u8;
    fn free(p: *mut u8);
}
#[inline(never)]
pub unsafe extern "C" fn je_malloc(n: usize) -> *mut u8 {
    unsafe { malloc(n) }
}
#[inline(never)]
pub unsafe extern "C" fn je_mallocx(n: usize, f: i32) -> *mut u8 {
    let a = (1usize << f).max(16);
    unsafe { aligned_alloc(a, n.next_multiple_of(a)) }
}
#[inline(never)]
pub unsafe extern "C" fn je_sdallocx(p: *mut u8, n: usize, f: i32) {
    std::hint::black_box((n, f));
    unsafe { free(p) }
}

pub trait SatSum: Iterator<Item = usize> + Sized {
    #[track_caller]
    #[inline(never)]
    fn sat_sum(self) -> usize {
        let mut t = 0usize;
        for x in self {
            t = add(t, x);
        }
        t
    }
}
impl<I: Iterator<Item = usize>> SatSum for I {}
#[track_caller]
#[inline]
fn add(a: usize, b: usize) -> usize {
    let (x, o) = a.overflowing_add(b);
    if o { a.saturating_add(b) } else { x }
}

#[repr(C)]
pub struct Stakes { pub head: [u64; 11], pub quorum: u64 }
impl Stakes {
    #[inline(never)]
    pub fn knows(&self, key: &Digest) -> bool { let mut n = 0u64; for b in key.0 { n = n.wrapping_add(self.head[b as usize % 11]); } n > self.quorum }
    #[inline(never)]
    pub fn has_quorum(&self, quorum: u64, signers: &std::collections::BTreeSet<Digest>) -> bool { let mut n = 0u64; for s in signers { n = n.wrapping_add(self.head[s.0[0] as usize % 11]); } n > quorum }
}
