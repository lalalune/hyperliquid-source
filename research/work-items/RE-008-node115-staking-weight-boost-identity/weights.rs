#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

pub mod l1_map {

    pub enum Rows<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Rows<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
                Self::Large(rows) => rows.next(),
            }
        }
    }
    pub enum IntoRows<K, V> {
        Small(vec_deque::IntoIter<(K, V)>),
        Large(btree_map::IntoIter<K, V>),
    }
    impl<K, V> Iterator for IntoRows<K, V> {
        type Item = (K, V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next(),
                Self::Large(rows) => rows.next(),
            }
        }
    }
    impl<K, V> IntoIterator for L1Map<K, V> {
        type Item = (K, V);
        type IntoIter = IntoRows<K, V>;
        #[inline]
        fn into_iter(self) -> IntoRows<K, V> {
            match self {
                Self::Small(rows) => IntoRows::Small(rows.into_iter()),
                Self::Large(rows) => IntoRows::Large(rows.into_iter()),
            }
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        fn rows(&self) -> Rows<'_, K, V> {
            match self {
                Self::Small(rows) => Rows::Small(rows.iter()),
                Self::Large(rows) => Rows::Large(rows.iter()),
            }
        }
    }
    impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
        pub fn or_default(self) -> &'a mut V {
            match self {
                Self::Vacant(slot) => slot.insert(V::default()),
                Self::Occupied(slot) => slot.into_mut(),
            }
        }
    }
    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
            let mut vec: Vec<(K, V)> = iter.into_iter().collect();
            vec.sort_by(|(a, _), (b, _)| a.cmp(b));
            vec.dedup_by(|a, b| {
                if a.0 == b.0 {
                    std::mem::swap(a, b);
                    true
                } else {
                    false
                }
            });
            if vec.len() > 64 {
                Self::Large(vec.into_iter().collect())
            } else {
                let mut d = VecDeque::from(vec);
                d.shrink_to_fit();
                Self::Small(d)
            }
        }
    }
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

    pub enum RowsMut<'a, K, V> {
        Small(vec_deque::IterMut<'a, (K, V)>),
        Large(btree_map::IterMut<'a, K, V>),
    }

    impl<'a, K, V> Iterator for RowsMut<'a, K, V> {
        type Item = (&'a K, &'a mut V);

        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(k, v)| (&*k, v)),
                Self::Large(rows) => rows.next(),
            }
        }
    }

    impl<K: Ord, V> L1Map<K, V> {
        pub fn values(&self) -> impl Iterator<Item = &V> {
            self.rows().map(|(_, v)| v)
        }
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            self.rows().map(|(k, v)| (k, v))
        }
        pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
            self.rows_mut().map(|(k, v)| (k, v))
        }
        #[inline]
        fn rows_mut(&mut self) -> RowsMut<'_, K, V> {
            match self {
                Self::Small(rows) => RowsMut::Small(rows.iter_mut()),
                Self::Large(rows) => RowsMut::Large(rows.iter_mut()),
            }
        }
    }
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    pub enum Vacant<'a, K, V> {
        Small {
            map: &'a mut VecDeque<(K, V)>,
            idx: usize,
            key: K,
        },
        Large(btree_map::VacantEntry<'a, K, V>),
    }
    pub enum Occupied<'a, K, V> {
        Small {
            map: &'a mut VecDeque<(K, V)>,
            idx: usize,
        },
        Large(btree_map::OccupiedEntry<'a, K, V>),
    }
    fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
    impl<K: Ord, V> L1Map<K, V> {
        /// Back to a ring when a tree has become small.
        #[inline]
        fn demote(&mut self, n: usize) {
            if let Self::Large(tree) = self
                && tree.len() < n
            {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
        pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
            self.demote(32);
            let position = if let Self::Small(rows) = self {
                let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
                if position.is_err() && rows.len() >= 64 {
                    *self = Self::Large(std::mem::take(rows).into_iter().collect());
                }
                Some(position)
            } else {
                None
            };
            match self {
                Self::Small(rows) => match position.expect("compact map was searched") {
                    Ok(idx) => Entry::Occupied(Occupied::Small { map: rows, idx }),
                    Err(idx) => Entry::Vacant(Vacant::Small { map: rows, idx, key }),
                },
                Self::Large(tree) => match tree.entry(key) {
                    btree_map::Entry::Vacant(entry) => Entry::Vacant(Vacant::Large(entry)),
                    btree_map::Entry::Occupied(entry) => Entry::Occupied(Occupied::Large(entry)),
                },
            }
        }
    }
    impl<'a, K: Ord, V> Occupied<'a, K, V> {
        #[inline(always)]
        pub fn into_mut(self) -> &'a mut V {
            match self {
                Self::Small { map, idx } => row_value(map, idx),
                Self::Large(entry) => entry.into_mut(),
            }
        }
    }
    /// The one bounds check that all ring borrows share (`entry.rs:64:17`).
    #[inline]
    fn row_value<'a, K, V>(map: &'a mut VecDeque<(K, V)>, idx: usize) -> &'a mut V {
        &mut map.get_mut(idx).expect("Out of bounds access").1
    }
    impl<'a, K: Ord, V> Vacant<'a, K, V> {
        #[inline(always)]
        pub fn insert(self, value: V) -> &'a mut V {
            match self.insert_entry(value) {
                Occupied::Small { map, idx } => row_value(map, idx),
                Occupied::Large(entry) => entry.into_mut(),
            }
        }
        #[inline(always)]
        pub fn insert_entry(self, value: V) -> Occupied<'a, K, V> {
            if let Self::Small { map, idx, key } = self {
                map.insert(idx, (key, value));
                return Occupied::Small { map, idx };
            }
            let Self::Large(entry) = self else { unreachable!() };
            Occupied::Large(entry.insert_entry(value))
        }
    }
}

use l1_map::L1Map;
use std::sync::LazyLock;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    A,
    B,
    C,
    D,
}
#[derive(Clone, Copy)]
pub struct Stake {
    epoch_min: u64,
    current: u64,
}
#[repr(C)]
pub struct StakeRow {
    limit: Option<usize>,
    active: L1Map<Address, Stake>,
}
#[repr(C)]
pub struct State {
    live: StakeRow,
    x: [u64; 20],
    profiles: L1Map<Address, [u64; 11]>,
    delegations: L1Map<Address, L1Map<Address, [u64; 3]>>,
    y: [u64; 63],
    min_self: u64,
}
unsafe extern "Rust" {
    safe fn other_protected(chain: Chain) -> &'static BTreeSet<Address>;
    safe fn make_protected() -> BTreeSet<Address>;
    safe fn is_eligible(state: &State, protected: &BTreeSet<Address>, a: &Address) -> bool;
    safe fn signer_of(state: &State, a: &Address) -> Address;
}
/// Scaffolding: bulk that keeps `select` in a codegen unit of its own.
macro_rules! ballast { ($($name:ident)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $name(x: u64) {
        std::hint::black_box(x + 0); std::hint::black_box(x + 1); std::hint::black_box(x + 2); std::hint::black_box(x + 3); std::hint::black_box(x + 4); std::hint::black_box(x + 5); std::hint::black_box(x + 6); std::hint::black_box(x + 7); std::hint::black_box(x + 8); std::hint::black_box(x + 9); std::hint::black_box(x + 10); std::hint::black_box(x + 11); std::hint::black_box(x + 12); std::hint::black_box(x + 13); std::hint::black_box(x + 14); std::hint::black_box(x + 15); std::hint::black_box(x + 16); std::hint::black_box(x + 17); std::hint::black_box(x + 18); std::hint::black_box(x + 19); std::hint::black_box(x + 20); std::hint::black_box(x + 21); std::hint::black_box(x + 22); std::hint::black_box(x + 23); std::hint::black_box(x + 24); std::hint::black_box(x + 25); std::hint::black_box(x + 26); std::hint::black_box(x + 27); std::hint::black_box(x + 28); std::hint::black_box(x + 29); std::hint::black_box(x + 30); std::hint::black_box(x + 31); std::hint::black_box(x + 32); std::hint::black_box(x + 33); std::hint::black_box(x + 34); std::hint::black_box(x + 35); std::hint::black_box(x + 36); std::hint::black_box(x + 37); std::hint::black_box(x + 38); std::hint::black_box(x + 39);
    }
)* } }
pub(crate) use ballast;
pub mod protected {
    use super::*;
    static LAST: LazyLock<BTreeSet<Address>> = LazyLock::new(make_protected);
    pub fn protected(chain: Chain) -> &'static BTreeSet<Address> {
        match chain {
            Chain::D => &LAST,
            _ => other_protected(chain),
        }
    }
}
pub mod math {
    pub fn checked_sum<'a>(mut values: impl Iterator<Item = &'a u64>) -> Option<u64> {
        values.try_fold(0u64, |sum, n| sum.checked_add(*n))
    }
}
pub mod select {
    super::ballast!(b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15 b16 b17 b18 b19 b20 b21 b22 b23 b24 b25 b26 b27 b28 b29 b30 b31 b32 b33 b34 b35 b36 b37 b38 b39 b40 b41 b42 b43 b44 b45 b46 b47 b48 b49 b50 b51 b52 b53 b54 b55 b56 b57 b58 b59 b60 b61 b62 b63 b64 b65 b66 b67 b68 b69 b70 b71 b72 b73 b74 b75 b76 b77 b78 b79 b80 b81 b82 b83 b84 b85 b86 b87 b88 b89 b90 b91 b92 b93 b94 b95 b96 b97 b98 b99 b100 b101 b102 b103 b104 b105 b106 b107 b108 b109 b110 b111 b112 b113 b114 b115 b116 b117 b118 b119);
    use super::math::checked_sum;
    use super::protected::protected;
    use super::*;
    use std::cmp::Reverse;
    fn select(row: &StakeRow, chain: Chain, state: &State) -> L1Map<Address, u64> {
        let mut rows: Vec<(Address, u64)> = row.active.iter().map(|(a, s)| (*a, s.epoch_min)).collect();
        let protected = protected(chain);
        rows.sort_by_key(|&(a, n)| (!protected.contains(&a), Reverse(n), a));
        let mut any = false;
        let mut map: L1Map<Address, u64> = rows
            .into_iter()
            .filter_map(|(a, n)| {
                if !is_eligible(state, protected, &a) {
                    return None;
                }
                if n > 0 {
                    any = true;
                }
                Some((a, n))
            })
            .take(row.limit.unwrap_or(usize::MAX))
            .collect();
        if !any {
            for (a, n) in map.iter_mut() {
                if protected.is_empty() || protected.contains(a) {
                    *n = n.saturating_add(1);
                }
            }
        }
        map
    }
    fn boost(map: &mut L1Map<Address, u64>, protected: &BTreeSet<Address>) -> Option<()> {
        let total = checked_sum(map.values())?;
        let (mut kept, mut max, mut all) = (0u64, 0u64, 0u64);
        for (a, n) in map.iter_mut() {
            let part = n.checked_mul(1000)?.checked_div(total)?;
            *n = part;
            if protected.contains(a) {
                kept = kept.checked_add(part)?;
                max = max.max(part);
            }
            all = all.checked_add(part)?;
        }
        let need = all
            .checked_mul(2)?
            .checked_add(max.checked_mul(3)?)?
            .checked_sub(kept.checked_mul(3)?)?;
        let count = protected.len() as u64;
        if count < 4 {
            return None;
        }
        let each = need.checked_add(1)?.div_ceil(count - 3);
        let mut sum = 0u64;
        for a in protected {
            let n = map.entry(*a).or_default();
            *n = n.checked_add(each)?;
            sum = sum.checked_add(*n)?;
        }
        Some(())
    }
    fn weights(row: &StakeRow, chain: Chain, state: &State) -> L1Map<Address, u64> {
        let kept = protected(chain);
        let mut map = select(row, chain, state);
        let _ = boost(&mut map, kept);
        map
    }
    #[unsafe(no_mangle)]
    pub fn validator_weights(row: &StakeRow, chain: Chain, state: &State) -> L1Map<Address, u64> {
        let map = weights(row, chain, state);
        map.into_iter().map(|(a, n)| (signer_of(state, &a), n)).collect()
    }
}
/// Scaffolding: other users of the shared instances, so that they stay out of line as in the node.
pub mod users {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn mutate(m: &mut L1Map<Address, u64>) {
        for (_, n) in m.iter_mut() {
            *n ^= 5;
        }
        for (_, n) in m.iter_mut() {
            *n += 5;
        }
    }
    #[unsafe(no_mangle)]
    pub fn enter(m: &mut L1Map<Address, u64>, a: Address, b: Address) {
        *m.entry(a).or_default() += 1;
        *m.entry(b).or_default() += 1;
    }
    #[unsafe(no_mangle)]
    pub fn read(m: &L1Map<Address, u64>) -> u64 {
        m.iter().map(|x| *x.1 ^ 7).sum()
    }
    #[unsafe(no_mangle)]
    pub fn release(m: L1Map<Address, u64>, n: L1Map<Address, u64>) {
        drop(m);
        drop(n)
    }
    #[unsafe(no_mangle)]
    pub fn walk(m: &BTreeMap<Address, u64>, n: &BTreeMap<Address, u64>) -> u64 {
        let mut s = 0;
        for x in m {
            s ^= x.1;
        }
        for x in n {
            s ^= x.1 + 2;
        }
        s
    }
    #[unsafe(no_mangle)]
    pub fn gather(v: Vec<(Address, u64)>) -> L1Map<Address, u64> {
        v.into_iter().collect()
    }
}
/// Scaffolding: more sorted row sizes, so that the sort code gets a codegen unit of its own.
pub mod sorts {
    macro_rules! sort { ($($name:ident $words:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(v: &mut Vec<[u64; $words]>) { v.sort_by_key(|x| (x[0] ^ $words, x[$words % 3])); }
    )* } }
    sort! { s3 3 s4 4 s5 5 s6 6 s7 7 s8 8 s9 9 s10 10 s11 11 s12 12 s13 13 s14 14 s15 15 s16 16 s17 17 s18 18 s19 19 s20 20 s21 21 s22 22 s23 23 s24 24 s25 25 s26 26 s27 27 }
}
