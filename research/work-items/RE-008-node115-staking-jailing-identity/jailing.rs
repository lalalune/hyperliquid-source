//! Jailing actions of a staking state, node #115 `0x3c3c260`: unjail oneself, jail oneself, or vote
//! to jail a validator. All names are ours. `verify.py` compiles this as a library crate `p`.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use l1_map::L1Map;
use time::Moment;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural { 0 } else { layout.align().trailing_zeros() as i32 }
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

/// Scaffolding: functions of a fixed size that move the borders between codegen units.
macro_rules! ballast { ($($name:ident)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $name(x: u64) {
        ballast!(@ x 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29);
    }
)* }; (@ $x:ident $($n:literal)*) => { $(std::hint::black_box($x + $n);)* } }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain { A, B, C, D }

pub mod time {
    use std::num::NonZeroI32;
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Moment { date: NonZeroI32, secs: u32, frac: u32 }
    unsafe extern "Rust" {
        safe fn add_secs(t: &Moment, secs: f64) -> Moment;
    }
    impl Moment {
        #[inline]
        pub fn after(self, secs: f64) -> Moment { add_secs(&self, secs) }
    }
}

/// Iterators of [`L1Map`].
pub mod l1_iter {
    use std::collections::{btree_map, vec_deque};
    ballast! {
        kl1_iter_0 kl1_iter_1 kl1_iter_2 kl1_iter_3 kl1_iter_4 kl1_iter_5 kl1_iter_6 kl1_iter_7
        kl1_iter_8 kl1_iter_9 kl1_iter_10 kl1_iter_11 kl1_iter_12 kl1_iter_13 kl1_iter_14 kl1_iter_15
        kl1_iter_16 kl1_iter_17 kl1_iter_18 kl1_iter_19
    }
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
    /// The votes against one validator: the map is a field of a struct.
    pub struct VoteMap<K, V> { store: super::l1_map::L1Map<K, V> }
    impl<K, V> IntoIterator for VoteMap<K, V> {
        type Item = (K, V);
        type IntoIter = IntoRows<K, V>;
        #[inline]
        fn into_iter(self) -> IntoRows<K, V> { self.store.into_iter() }
    }
}

/// Entries of [`L1Map`].
pub mod l1_entry {
    use std::collections::{VecDeque, btree_map};
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    pub enum Vacant<'a, K, V> {
        Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K },
        Large(btree_map::VacantEntry<'a, K, V>),
    }
    pub enum Occupied<'a, K, V> {
        Small { map: &'a mut VecDeque<(K, V)>, idx: usize },
        Large(btree_map::OccupiedEntry<'a, K, V>),
    }
    impl<'a, K: Ord, V> Vacant<'a, K, V> {
        #[inline(always)]
        pub fn insert(self, value: V) -> &'a mut V { self.insert_entry(value).into_mut() }
        pub fn insert_entry(self, value: V) -> Occupied<'a, K, V> {
            if let Self::Small { map, idx, key } = self {
                map.insert(idx, (key, value));
                return Occupied::Small { map, idx };
            }
            let Self::Large(entry) = self else { unreachable!() };
            Occupied::Large(entry.insert_entry(value))
        }
    }
    impl<'a, K: Ord, V> Occupied<'a, K, V> {
        pub fn into_mut(self) -> &'a mut V {
            match self {
                Self::Small { map, idx } => row_value(map, idx),
                Self::Large(entry) => entry.into_mut(),
            }
        }
        pub fn get(&self) -> &V {
            match self {
                Self::Small { map, idx } => &map.get(*idx).expect("Out of bounds access").1,
                Self::Large(entry) => entry.get(),
            }
        }
        pub fn get_mut(&mut self) -> &mut V {
            match self {
                Self::Small { map, idx } => row_value(map, *idx),
                Self::Large(entry) => entry.get_mut(),
            }
        }
        pub fn insert(&mut self, value: V) -> V { std::mem::replace(self.get_mut(), value) }
    }
    #[inline]
    fn row_value<'a, K, V>(map: &'a mut VecDeque<(K, V)>, idx: usize) -> &'a mut V {
        &mut map.get_mut(idx).expect("Out of bounds access").1
    }
}

/// A map that keeps few rows in a sorted ring and many rows in a tree.
pub mod l1_map {
    pub use super::l1_entry::*;
    use super::l1_iter::*;
    use std::collections::{BTreeMap, VecDeque, btree_map};
    ballast! {
        kl1_map_0 kl1_map_1 kl1_map_2 kl1_map_3 kl1_map_4 kl1_map_5 kl1_map_6 kl1_map_7
        kl1_map_8 kl1_map_9 kl1_map_10 kl1_map_11 kl1_map_12 kl1_map_13 kl1_map_14 kl1_map_15
        kl1_map_16 kl1_map_17 kl1_map_18 kl1_map_19 kl1_map_20 kl1_map_21 kl1_map_22 kl1_map_23
        kl1_map_24 kl1_map_25 kl1_map_26 kl1_map_27 kl1_map_28 kl1_map_29 kl1_map_30 kl1_map_31
        kl1_map_32 kl1_map_33 kl1_map_34 kl1_map_35 kl1_map_36 kl1_map_37 kl1_map_38 kl1_map_39
    }
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K, V> IntoIterator for L1Map<K, V> {
        type Item = (K, V);
        type IntoIter = IntoRows<K, V>;
        #[inline]
        fn into_iter(self) -> IntoRows<K, V> {
            match self {
                Self::Large(rows) => IntoRows::Large(rows.into_iter()),
                Self::Small(rows) => IntoRows::Small(rows.into_iter()),
            }
        }
    }
    fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        fn rows(&self) -> Rows<'_, K, V> {
            match self {
                Self::Small(rows) => Rows::Small(rows.iter()),
                Self::Large(rows) => Rows::Large(rows.iter()),
            }
        }
        pub fn values(&self) -> impl Iterator<Item = &V> { self.rows().map(|(_, v)| v) }
        #[inline]
        pub fn contains_key(&self, k: &K) -> bool {
            match self {
                Self::Small(d) => position(d, k).is_ok(),
                Self::Large(m) => m.contains_key(k),
            }
        }
        #[inline]
        pub fn get(&self, k: &K) -> Option<&V> {
            match self {
                Self::Small(d) => {
                    let i = position(d, k).ok()?;
                    d.get(i).map(|(_, v)| v)
                }
                Self::Large(m) => m.get(k),
            }
        }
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
}

pub mod error {
    /// 0x70 bytes; `Ok(())` is tag 0x1a2. Four tags are read off the node. The other variants only
    /// make the drop glue large enough to stay a call.
    #[repr(u16)]
    pub enum UserError {
        First = 0,
        Disabled = 0x99,
        TooSoon = 0x9f,
        JailedUntil(super::time::Moment) = 0xa0,
        A(Box<dyn Fn()>) = 0x3d,
        Wide([u128; 6]) = 0x50,
        B(String, Vec<[u64; 2]>) = 0x5a,
        C(Vec<u8>) = 0x77,
        D(String, String) = 0x94,
        E(Vec<u64>, String) = 0xb1,
        F(std::collections::BTreeMap<u64, u64>) = 0xce,
        G(Vec<String>) = 0xeb,
        H(Box<dyn Fn(u8)>, String) = 0x108,
        I(std::collections::BTreeMap<u32, String>) = 0x125,
        J(Vec<Vec<u8>>) = 0x142,
        K(String, u8, Vec<u32>) = 0x15f,
        L(std::sync::Arc<u64>) = 0x17c,
        Last = 0x1a1,
    }
}

/// Functions of the node that are declared or stand-ins here: only their signatures matter.
mod parts {
    use super::*;
    unsafe extern "Rust" {
        pub safe fn exempt_base(chain: Chain) -> &'static BTreeSet<Address>;
        pub safe fn validator_weights(row: &[u64; 9], chain: Chain, s: &staking::Staking) -> L1Map<Address, u64>;
        safe fn x_keep(a: &Address, s: &staking::Staking) -> bool;
        safe fn x_jail(s: &mut staking::Staking, chain: Chain, who: &Address, until: &Option<Moment>);
        safe fn x_row(h: &History, round: u64) -> Option<(&u64, &[u64; 9])>;
        pub safe fn x_add(t: &mut staking::Tracker, who: u128, who2: u32, by: &Signers, at: &Moment, w: &L1Map<Address, u64>) -> Option<Votes>;
        pub safe fn x_take(t: &mut staking::Tracker, who: &Address) -> Option<l1_iter::VoteMap<Address, Moment>>;
        safe fn make_gate() -> [u64; 3];
    }
    static GATE: LazyLock<[u64; 3]> = LazyLock::new(make_gate);
    #[inline]
    pub fn warm() { LazyLock::force(&GATE); }

    #[repr(C)]
    pub struct History { rows: L1Map<u64, [u64; 9]>, anchor: u64, more: [u64; 2] }
    impl History {
        pub(crate) fn current(&self, round: u64) -> Option<&[u64; 9]> { self.row(round).map(|(_, r)| r) }
        /// Stand-in for `0x3be6f50`.
        #[inline(never)]
        pub(crate) fn row(&self, round: u64) -> Option<(&u64, &[u64; 9])> { x_row(self, round) }
    }

    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub enum Never {}
    impl Clone for Never { fn clone(&self) -> Self { match *self {} } }
    pub struct Votes { pub first: L1Map<Address, Moment>, pub second: L1Map<Never, Moment> }
    pub struct Signers { pub first: Option<Address>, pub second: Option<Never> }

    impl staking::Staking {
        /// Stand-in for `0x3c35a10`.
        #[inline(never)]
        pub(crate) fn jail(&mut self, chain: Chain, who: &Address, until: Option<Moment>) { x_jail(self, chain, who, &until) }
        #[inline]
        pub(crate) fn exempt_rows(&self, chain: Chain) -> impl Iterator<Item = Address> {
            exempt_base(chain).iter().filter(|a| x_keep(a, self)).copied()
        }
        #[inline]
        pub(crate) fn exempt(&self, chain: Chain) -> BTreeSet<Address> { self.exempt_rows(chain).collect() }
    }
}

pub mod staking {
    use super::{*, error::UserError, parts::*};
    use std::hint::black_box;
    ballast! {
        kstaking_0 kstaking_1 kstaking_2 kstaking_3 kstaking_4 kstaking_5 kstaking_6 kstaking_7
        kstaking_8 kstaking_9 kstaking_10 kstaking_11 kstaking_12 kstaking_13 kstaking_14 kstaking_15
        kstaking_16 kstaking_17 kstaking_18 kstaking_19
    }
    #[repr(C)]
    pub struct Tracker { before: [u64; 3], targets: L1Map<Address, [u64; 5]> }
    impl Tracker {
        /// Stand-in for `0x368fa30`: record a vote, `Some` once the target has enough weight.
        #[inline(never)]
        pub(crate) fn add(&mut self, who: Address, by: Signers, at: &Moment, w: &L1Map<Address, u64>, u: &()) -> Option<Votes> {
            black_box(u);
            x_add(self, who.0[0..16].try_into().map(u128::from_le_bytes).unwrap(), u32::from_le_bytes([who.0[16], who.0[17], who.0[18], who.0[19]]), &by, at, w)
        }
        /// Stand-in for `0x3676a30`: remove and return the votes against `who`.
        #[inline(never)]
        #[track_caller]
        pub(crate) fn take_votes(&mut self, who: Address) -> Option<l1_iter::VoteMap<Address, Moment>> {
            black_box(std::panic::Location::caller());
            x_take(self, &who)
        }
    }
    #[repr(C)]
    pub struct Profile { head: [u64; 7], pad: [u8; 4], signer: Address, tail: [u8; 8] }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 9],
        pub(crate) history: History,        // 0x48
        round: u64,                         // 0x80
        b: [u64; 2],
        pub(crate) tracker: Tracker,        // 0x98
        profiles: L1Map<Address, Profile>,  // 0xd0
        c: [u64; 18],
        jailed: BTreeSet<Address>,          // 0x180
        d: [u64; 2],
        until: L1Map<Address, Moment>,      // 0x1a8
        last: L1Map<Address, Moment>,       // 0x1c8
        disabled: L1Map<Address, [u64; 4]>, // 0x1e8
    }
    #[repr(u8)]
    pub enum Action { Unjail, JailSelf, Vote { validator: Address, until: Moment } }

    #[inline]
    fn plus(a: u64, b: u64) -> u64 {
        let (s, o) = a.overflowing_add(b);
        if o { a.saturating_add(b) } else { s }
    }

    impl Staking {
        /// A signer leaves jail, at most once in 300 seconds and not before its jail time ends.
        /// Members of the exempt set skip both checks.
        fn unjail(&mut self, chain: Chain, now: &Moment, signer: &Address) -> Result<(), UserError> {
            if self.disabled.contains_key(signer) {
                return Err(UserError::Disabled);
            }
            if !self.jailed.contains(signer) {
                return Ok(());
            }
            if !self.exempt(chain).contains(signer) {
                if let Some(&until) = self.until.get(signer)
                    && until > *now
                {
                    return Err(UserError::JailedUntil(until));
                }
                match self.last.entry(*signer) {
                    l1_map::Entry::Occupied(mut e) => {
                        if e.get().after(300.0) > *now {
                            return Err(UserError::TooSoon);
                        }
                        e.insert(*now);
                    }
                    l1_map::Entry::Vacant(e) => {
                        e.insert(*now);
                    }
                }
            }
            self.jailed.remove(signer);
            Ok(())
        }
        #[inline]
        fn row(&self) -> Option<&[u64; 9]> { self.history.current(self.round) }

        /// Record a vote. Once the votes suffice, jail until their weighted median time.
        fn vote(&mut self, chain: Chain, signer: &Address, validator: Address, until: Moment) {
            if !self.profiles.values().any(|p| p.signer == validator) {
                // The node searches this map too and leaves in both cases.
                if self.disabled.contains_key(&validator) {
                    return;
                }
                return;
            }
            let Some(weights) = self.row().map(|r| validator_weights(r, chain, self)) else { return };
            let exempt = self.exempt(chain);
            if !exempt.contains(&validator)
                && self.tracker.add(validator, Signers { first: Some(*signer), second: None }, &until, &weights, &()).is_some()
            {
                let Some(votes) = self.tracker.take_votes(validator) else { return };
                let mut rows: Vec<(Moment, u64)> =
                    votes.into_iter().filter_map(|(k, t)| weights.get(&k).map(|w| (t, *w))).collect();
                rows.sort();
                let mut total = 0;
                for r in &rows {
                    total = plus(total, r.1);
                }
                let mut sum = 0u64;
                let mut at = None;
                for (t, w) in rows {
                    sum = plus(sum, w);
                    if sum.saturating_mul(2) >= total {
                        at = Some(t);
                        break;
                    }
                }
                if at.is_none() {
                    return;
                }
                self.jail(chain, &validator, at);
            }
        }

        #[unsafe(no_mangle)]
        pub fn apply(&mut self, chain: Chain, now: &Moment, signer: &Address, action: &Action) -> Result<(), UserError> {
            warm();
            match action {
                &Action::Unjail => return self.unjail(chain, now, signer),
                &Action::JailSelf => self.jail(chain, signer, None),
                &Action::Vote { validator, until } => self.vote(chain, signer, validator, until),
            }
            Ok(())
        }
    }
}

/// Scaffolding: other users of the shared functions, as the node has, so that they stay calls.
pub mod shared {
    use super::{*, parts::Never};
    use std::collections::btree_map::IntoIter;
    #[unsafe(no_mangle)]
    pub fn n1(r: &mut IntoIter<Address, Moment>) -> Option<(Address, Moment)> { r.next() }
    pub fn n2(r: &mut IntoIter<Never, Moment>) -> bool { r.next().is_some() }
    type Step = fn(&mut IntoIter<Never, Moment>) -> bool;
    #[unsafe(no_mangle)]
    pub static N2: &(dyn Sync + Send) = &(n2 as Step);
}
pub mod users {
    use super::{*, parts::*};
    ballast! {
        kusers_0 kusers_1 kusers_2 kusers_3 kusers_4
    }
    #[unsafe(no_mangle)]
    pub fn u1(m: &L1Map<Address, [u64; 4]>, a: &Address) -> bool { m.contains_key(a) }
    #[unsafe(no_mangle)]
    pub fn u2(m: &mut L1Map<Address, Moment>, a: &Address, t: Moment) -> bool {
        let r = m.get(a).is_some();
        match m.entry(*a) {
            l1_map::Entry::Occupied(mut e) => {
                if *e.get() > t {
                    e.insert(t);
                }
            }
            l1_map::Entry::Vacant(e) => {
                e.insert(t);
            }
        }
        r
    }
    #[unsafe(no_mangle)]
    pub fn u3(m: BTreeSet<Address>, n: BTreeSet<Address>, o: L1Map<Address, u64>, p: L1Map<Address, u64>) {
        drop(m);
        drop(o);
        drop(n);
        drop(p)
    }
    #[unsafe(no_mangle)]
    pub fn u4(m: &mut BTreeSet<Address>, a: &Address) { m.remove(a); }
    #[unsafe(no_mangle)]
    pub fn u5(m: L1Map<Address, Moment>, w: &L1Map<Address, u64>) -> Vec<(Moment, u64)> {
        m.into_iter().filter_map(|(k, t)| w.get(&k).map(|w| (t, *w))).collect()
    }
    #[unsafe(no_mangle)]
    pub fn u6(m: &staking::Staking, c: Chain) -> BTreeSet<Address> { m.exempt_rows(c).collect() }
    #[unsafe(no_mangle)]
    pub fn u7(m: &L1Map<Address, staking::Profile>, n: &BTreeMap<Address, staking::Profile>) -> usize {
        let mut k = 0;
        for v in m.values() {
            k ^= v as *const _ as usize;
        }
        for v in n {
            k ^= v.1 as *const _ as usize;
        }
        for v in n {
            k += v.1 as *const _ as usize;
        }
        k
    }
    #[unsafe(no_mangle)]
    pub fn u8_(o: Option<L1Map<Address, Moment>>, p: Option<L1Map<Address, Moment>>) {
        drop(o);
        drop(p)
    }
    #[unsafe(no_mangle)]
    pub fn u9(m: &mut BTreeSet<Address>, a: &Address) { m.remove(a); }
    #[unsafe(no_mangle)]
    pub fn u10(m: &mut staking::Staking, c: Chain, a: &Address) {
        m.jail(c, a, None);
        m.history.row(5);
        m.tracker.take_votes(*a);
    }
    #[unsafe(no_mangle)]
    pub fn u11(m: &staking::Staking, c: Chain) -> usize {
        let a: BTreeSet<Address> = m.exempt_rows(c).collect();
        a.len()
    }
    pub(crate) fn u12(a: Option<Votes>, b: Option<Votes>) {
        drop(a);
        drop(b)
    }
    #[unsafe(no_mangle)]
    pub fn u13(m: &mut staking::Staking, a: &Address, t: &Moment, w: &L1Map<Address, u64>) {
        let x = m.tracker.add(*a, Signers { first: None, second: None }, t, w, &());
        let y = m.tracker.add(*a, Signers { first: Some(*a), second: None }, t, w, &());
        u12(x, y)
    }
}
/// Scaffolding: other element types, so that the sort, `Vec` and `VecDeque` code get codegen units
/// of their own.
pub mod sorts {
    macro_rules! sort { ($($name:ident $words:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(v: &mut Vec<[u64; $words]>) { v.sort_by_key(|x| (x[0] ^ $words, x[$words % 3])); }
    )* } }
    sort! {
        s3 3 s4 4 s5 5 s6 6
    }
}
pub mod vecs {
    macro_rules! vecs { ($($name:ident $n:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(mut v: Vec<[u16; $n]>, k: [u16; $n]) {
            v.push(k);
            v.shrink_to_fit();
        }
    )* } }
    vecs! {
        vec0 33 vec1 34 vec2 35 vec3 36 vec4 37 vec5 38 vec6 39 vec7 40 vec8 41 vec9 42
        vec10 43 vec11 44 vec12 45 vec13 46 vec14 47
    }
}
pub mod ba {
    ballast! {
        ba_0 ba_1 ba_2 ba_3 ba_4 ba_5 ba_6 ba_7
        ba_8 ba_9 ba_10 ba_11 ba_12 ba_13 ba_14 ba_15
        ba_16 ba_17 ba_18 ba_19
    }
}
pub mod deq {
    use std::collections::VecDeque;
    macro_rules! deq { ($($name:ident $n:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(v: &mut VecDeque<[u16; $n]>, k: [u16; $n]) -> bool {
            v.push_back(k);
            v.shrink_to_fit();
            v.make_contiguous();
            v.truncate(3);
            v.binary_search(&k).is_ok()
        }
    )* } }
    deq! {
        deq0 33 deq1 34 deq2 35 deq3 36 deq4 37 deq5 38 deq6 39 deq7 40 deq8 41 deq9 42
        deq10 43 deq11 44 deq12 45 deq13 46 deq14 47 deq15 48 deq16 49 deq17 50 deq18 51 deq19 52
        deq20 53 deq21 54 deq22 55 deq23 56 deq24 57
    }
}
