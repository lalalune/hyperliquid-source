// SPDX-License-Identifier: MIT
//! RE-004 #3908. Node #115 address and token gate, two state projections.
#![forbid(unsafe_code)]
#[path = "../../../src/action-dispatch/src/checks/special.rs"]
mod family;
#[path = "../../../src/action-dispatch/src/checks/keys.rs"]
mod keys;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
use family::{Family::*, within};
use hashbrown::HashTable;
use indexmap::IndexMap;
use std::num::NonZeroI32;
use std::{
    hash::{Hash, Hasher},
    sync::LazyLock,
};
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct Address([u8; 20]);
impl Hash for Address {
    #[inline(always)]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}
// The published open-order-row packet identifies the epoch initializer.
// Only the flag at +0x3e is consumed here.
// Adapted from RE-004-node115-open-order-row/src/lib.rs (MIT).
// The order of the default writes matters in the vacant branch.
#[repr(C)]
#[derive(Clone, Copy)]
struct EpochTime {
    date: NonZeroI32,
    seconds: u32,
    nanos: u32,
}
#[derive(Clone, Copy)]
pub struct Totals {
    before: [u64; 4],
    time: EpochTime,
    choice: Option<bool>,
    flag: bool,
    byte: u8,
    count: u64,
    after: u64,
}
impl Default for Totals {
    fn default() -> Self {
        Self {
            before: [0; 4],
            time: EpochTime {
                date: NonZeroI32::new((1970 << 13) | 0x1a).unwrap(),
                seconds: 0,
                nanos: 0,
            },
            choice: None,
            flag: false,
            byte: 0,
            count: 0,
            after: 0,
        }
    }
}
pub static FALLBACK: LazyLock<Totals> = LazyLock::new(Totals::default);
#[repr(C)]
pub struct Group {
    pad: [u8; 0x60],
    map: Map<[u64; 15]>,
    rest: [u8; 0x510 - 0xa8],
}
#[repr(C)]
pub struct Token {
    pad: [u8; 0x12c],
    maybe: Option<Address>,
}
#[repr(C)]
pub struct State<const GAP: usize> {
    a: [u8; 0xa8],
    tokens: Vec<Token>,
    b: [u8; 0x3f0 - 0xc0],
    users: Map<[u64; 10]>,
    c: [u8; GAP],
    groups: Vec<Group>,
    d: [u8; 0x968 - 0x7d8],
    totals: IndexMap<Address, Totals>,
}
#[inline(always)]
fn skip(a: &Address) -> bool {
    within(P30, &a.0) || within(P31, &a.0) || within(P32, &a.0)
}
use std::hash::{BuildHasher, RandomState};
#[repr(C)]
struct Entry<V> {
    v: V,
    hash: u64,
    key: Address,
}
#[repr(C)]
struct Map<V> {
    rows: Vec<Entry<V>>,
    table: HashTable<usize>,
    seeds: RandomState,
}
#[inline(never)]
fn hash(state: RandomState, a: &Address) -> u64 {
    state.hash_one(a)
}

mod bucket {
    use super::*;
    #[inline(never)]
    pub fn find<'a, V>(
        table: &'a HashTable<usize>,
        h: u64,
        pred: (&Address, &[Entry<V>]),
    ) -> Option<&'a usize> {
        let (a, s) = pred;
        table.find(h, |&i| s[i].key == *a)
    }
}
use bucket::find;
#[inline(always)]
fn inside<V>(m: &Map<V>, original: &Address) -> bool {
    let key = *original;
    match m.rows.len() {
        1 => key == m.rows[0].key,
        0 => false,
        _ => {
            let h = hash(m.seeds.clone(), original);
            let f = (&key, m.rows.as_slice());
            find(&m.table, h, f).is_some()
        }
    }
}
#[inline(always)]
fn read<const GAP: usize>(s: &State<GAP>, k: Address) -> &Totals {
    s.totals.get(&k).unwrap_or(&FALLBACK)
}
mod special {
    use super::*;
    pub static SPECIAL: Address = Address([0x22; 20]);
}
use special::SPECIAL;
#[inline(always)]
fn deduction<const GAP: usize>(s: &State<GAP>, a: &Address, b: &Address) -> (u64, bool) {
    if skip(b) {
        return (0, false);
    }
    if !read(s, *a).flag {
        if s.groups.iter().any(|g| inside(&g.map, b))
            || inside(&s.users, b)
            || b == &SPECIAL
            || within(P20, &b.0)
        {
            return (0, false);
        }
        if let Some(owner) = s.token(0).maybe {
            if *a == owner {
                return (0, true);
            }
        }
    }
    if skip(a) {
        return (0, false);
    }
    (1_000_000, false)
}

pub fn compact(s: &State<{ 0x7c0 - 0x438 }>, a: &Address, b: &Address) -> (u64, bool) {
    deduction(s, a, b)
}
pub fn extended(s: &State<{ 0x1330 - 0x438 }>, a: &Address, b: &Address) -> (u64, bool) {
    deduction(s, a, b)
}

// Entry path used by the two callers when they update byte +0x3e.
pub fn flag_row<'a>(m: &'a mut IndexMap<Address, Totals>, a: &Address) -> &'a mut Totals {
    defaulted(m.entry(*a))
}
#[inline(never)]
fn defaulted(e: indexmap::map::Entry<'_, Address, Totals>) -> &mut Totals {
    e.or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    type Small = State<{ 0x7c0 - 0x438 }>;
    type Large = State<{ 0x1330 - 0x438 }>;
    const A: Address = Address([7; 20]);
    const B: Address = Address([9; 20]);

    fn map<V: Default>(keys: &[Address]) -> Map<V> {
        let mut table = HashTable::new();
        let seeds = RandomState::new();
        let rows: Vec<_> = keys
            .iter()
            .map(|&key| Entry {
                key,
                hash: hash(seeds.clone(), &key),
                v: V::default(),
            })
            .collect();
        for (i, row) in rows.iter().enumerate() {
            table.insert_unique(row.hash, i, |&j| rows[j].hash);
        }
        Map { rows, table, seeds }
    }

    fn state<const GAP: usize>(maybe: Option<Address>) -> State<GAP> {
        State {
            a: [0; 0xa8],
            tokens: vec![Token {
                pad: [0; 0x12c],
                maybe,
            }],
            b: [0; 0x3f0 - 0xc0],
            users: map(&[]),
            c: [0; GAP],
            groups: vec![],
            d: [0; 0x968 - 0x7d8],
            totals: IndexMap::new(),
        }
    }
    fn group(keys: &[Address]) -> Group {
        Group {
            pad: [0; 0x60],
            map: map(keys),
            rest: [0; 0x510 - 0xa8],
        }
    }
    fn addr(first: u8, suffix: u64) -> Address {
        let mut bytes = [0; 20];
        bytes[0] = first;
        bytes[12..].copy_from_slice(&suffix.to_be_bytes());
        Address(bytes)
    }

    #[test]
    fn row_updates() {
        let mut s: Small = state(Some(A));
        let a = flag_row(&mut s.totals, &A);
        assert!(!a.flag);
        a.flag = true;
        assert_eq!(compact(&s, &A, &B), (1_000_000, false));
        assert!(flag_row(&mut s.totals, &A).flag);
        flag_row(&mut s.totals, &A).flag = false;
        assert_eq!(compact(&s, &A, &B), (0, true));
        flag_row(&mut s.totals, &B).flag = true;
        assert_eq!(s.totals.len(), 2);
        assert!(!read(&s, A).flag);
        assert!(read(&s, B).flag);
    }
    #[test]
    fn layout() {
        assert_eq!(offset_of!(Small, totals), 0x968);
        assert_eq!(offset_of!(Large, totals), 0x14d8);
        assert_eq!(offset_of!(Small, groups), 0x7c0);
        assert_eq!(offset_of!(Large, groups), 0x1330);
        assert_eq!(offset_of!(Large, users), 0x3f0);
        assert_eq!(offset_of!(Small, tokens), 0xa8);
        assert_eq!(offset_of!(Token, maybe), 0x12c);
        assert_eq!(offset_of!(Totals, flag), 0x3e);
        assert_eq!(size_of::<Totals>(), 64);
        assert_eq!(size_of::<Group>(), 0x510);
        assert_eq!(offset_of!(Group, map), 0x60);
        assert_eq!(size_of::<Entry<[u64; 15]>>(), 0x98);
        assert_eq!(size_of::<Entry<[u64; 10]>>(), 0x70);
        assert_eq!(offset_of!(Entry<[u64; 15]>, key), 0x80);
        assert_eq!(offset_of!(Entry<[u64; 10]>, key), 0x58);
    }

    #[test]
    fn group_and_user_membership() {
        let mut s: Large = state(Some(A));
        for (keys, hit) in [
            (&[][..], false),
            (&[A], false),
            (&[B], true),
            (&[A, SPECIAL], false),
            (&[A, B], true),
        ] {
            s.users = map(&[]);
            s.groups = vec![group(&[A]), group(keys)];
            assert_eq!(extended(&s, &A, &B), (0, !hit));
            s.groups.clear();
            s.users = map(keys);
            assert_eq!(extended(&s, &A, &B), (0, !hit));
        }
    }
    #[test]
    fn ranges_and_owner_precedence() {
        let mut s: Small = state(None);
        for (prefix, end) in [(0x30, 1_000_000), (0x31, 1_000_000), (0x32, 99_999)] {
            for suffix in [0, end - 1, end] {
                let key = addr(prefix, suffix);
                let full = if suffix == end { 1_000_000 } else { 0 };
                assert_eq!(compact(&s, &key, &B), (full, false));
                assert_eq!(compact(&s, &A, &key), (full, false));
                s.tokens[0].maybe = Some(key);
                assert_eq!(compact(&s, &key, &B), (0, true));
                s.tokens[0].maybe = None;
            }
        }
        s.tokens[0].maybe = Some(A);
        for key in [SPECIAL, addr(0x20, 0), addr(0x20, 99_998)] {
            assert_eq!(compact(&s, &A, &key), (0, false));
        }
        assert_eq!(compact(&s, &A, &addr(0x20, 99_999)), (0, true));
        let mut near = SPECIAL;
        near.0[19] ^= 1;
        assert_eq!(compact(&s, &A, &near), (0, true));
        s.tokens[0].maybe = Some(near);
        assert_eq!(compact(&s, &SPECIAL, &B), (1_000_000, false));
    }

    #[test]
    fn set_flag_bypasses_membership_and_token_but_not_first_filter() {
        let mut s: Large = state(None);
        s.users = map(&[B]);
        s.tokens.clear();
        s.totals.insert(
            A,
            Totals {
                flag: true,
                ..*FALLBACK
            },
        );
        assert_eq!(extended(&s, &A, &B), (1_000_000, false));
        assert_eq!(extended(&s, &A, &SPECIAL), (1_000_000, false));
        assert_eq!(extended(&s, &A, &addr(0x30, 0)), (0, false));
        s.totals.get_mut(&A).unwrap().flag = false;
        assert_eq!(extended(&s, &A, &B), (0, false));
    }
    #[test]
    #[should_panic(expected = "unwrap")]
    fn empty_token_vector() {
        let mut s: Small = state(None);
        s.tokens.clear();
        compact(&s, &A, &B);
    }
}

// Variable-length control for the single-write address hash.
pub fn hash_bytes(seed: &RandomState, bytes: &[u8]) -> u64 {
    let mut state = seed.build_hasher();
    state.write(bytes);
    state.finish()
}

#[test]
fn address_has_no_length_prefix() {
    let seed = RandomState::new();
    for first in [0, 0x22, 0xff] {
        let a = Address([first; 20]);
        assert_eq!(hash(seed.clone(), &a), hash_bytes(&seed, &a.0));
    }
}
