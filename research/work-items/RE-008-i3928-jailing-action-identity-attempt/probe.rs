//! CStaking jailing action of node #115, 0x3c3c260..0x3c3cfb1.
#![allow(dead_code, improper_ctypes)]
use base::{Address, L1Map, Time, Wei};
use base::l1_map::Entry;
use std::collections::{BTreeSet, btree_map, btree_set, vec_deque};
use std::sync::LazyLock;

pub mod jem {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
        fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
        fn _rjem_rallocx(p: *mut u8, size: usize, flags: i32) -> *mut u8;
    }
    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }
    pub struct Jem;
    unsafe impl GlobalAlloc for Jem {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l.align(), l.size());
            unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
        }
        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { _rjem_sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
        #[inline]
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            let f = flags(l.align(), n);
            unsafe { if f == 0 { _rjem_realloc(p, n) } else { _rjem_rallocx(p, n, f) } }
        }
    }
    #[global_allocator]
    static A: Jem = Jem;
}

static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect());
#[inline]
fn cached_arguments() -> &'static str { &ARGUMENTS }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Never {}
#[repr(u16)]
pub enum Error {
    Wide([u64; 13]) = 0,
    Disabled = 0x99,
    UnjailCooldown = 0x9f,
    JailedUntil(Time) = 0xa0,
    Last = 0x1a1,
}

#[repr(u8)]
pub enum Action { Unjail, SelfJail, Vote { target: Address, until: Time } }

#[repr(C)]
pub struct Record { a: [u64; 7], b: u32, signer: Address, c: [u32; 2] }
pub struct Row72(pub [u64; 9]);
pub struct History { rows: L1Map<u64, Row72>, anchor: u64 }
pub struct Retired { round: u64, owner: Address }

pub struct Signers<A, B> { first: Option<A>, second: Option<B> }
pub struct Votes<A, B, V> { first: L1Map<A, V>, second: L1Map<B, V> }
pub struct Tracker { a: [u64; 3], map: L1Map<Address, [u64; 9]> }

#[repr(C)]
pub struct CStaking {
    a: [u64; 9],
    history: History,        // 0x48
    b: [u64; 2],
    round: u64,              // 0x80
    c: [u64; 2],
    tracker: Tracker,        // 0x98
    records: L1Map<Address, Record>, // 0xd0
    d: [u64; 18],
    jailed: BTreeSet<Address>, // 0x180
    e: [u64; 2],
    jailed_until: L1Map<Address, Time>, // 0x1a8
    last_unjail: L1Map<Address, Time>,  // 0x1c8
    disabled: L1Map<Address, Retired>,  // 0x1e8
}

unsafe extern "Rust" {
    fn protected(chain: u8) -> &'static BTreeSet<Address>;
    fn active_weights(row: &Row72, chain: u8, state: &CStaking) -> L1Map<Address, Wei>;
    fn add_seconds(t: &Time, secs: f64) -> Time;
}

pub mod callees {
    use super::*;
    unsafe extern "Rust" {
        fn x_jail(s: &mut CStaking, chain: u8, v: &Address, until: Option<Time>);
        fn x_row(h: &History, round: u64) -> Option<(&u64, &Row72)>;
        fn x_add(t: &mut Tracker, k: (u64, u64, u32), s: Signers<Address, Never>, v: &Time, q: &L1Map<Address, Wei>, n: &()) -> Option<Votes<Address, Never, Time>>;
        fn x_take(t: &mut Tracker, k: &Address, at: &'static std::panic::Location<'static>) -> Option<L1Map<Address, Time>>;
        fn x_entry<'a>(m: &'a mut L1Map<Address, Time>, k: &Address) -> Entry<'a, Address, Time>;
        fn x_signer(s: &CStaking, a: &Address) -> Option<Address>;
    }
    impl CStaking {
        #[inline(never)]
        pub fn jail(&mut self, chain: u8, v: &Address, until: Option<Time>) { unsafe { x_jail(self, chain, v, until) } }
        #[inline(never)]
        pub fn signer_of(&self, a: &Address) -> Option<Address> { unsafe { x_signer(self, a) } }
    }
    #[inline(never)]
    pub fn entry<'a>(m: &'a mut L1Map<Address, Time>, k: &Address) -> Entry<'a, Address, Time> { unsafe { x_entry(m, k) } }
    impl History {
        pub fn at(&self, round: u64) -> Option<&Row72> { self.row(round).map(|(_, r)| r) }
        #[inline(never)]
        pub fn row(&self, round: u64) -> Option<(&u64, &Row72)> { unsafe { x_row(self, round) } }
    }
    impl Tracker {
        #[inline(never)]
        pub fn add(&mut self, k: Address, s: Signers<Address, Never>, v: &Time, q: &L1Map<Address, Wei>, n: &()) -> Option<Votes<Address, Never, Time>> {
            let b = |i: usize| u64::from_le_bytes(k.0[i..i + 8].try_into().unwrap());
            unsafe { x_add(self, (b(0), b(8), b(12) as u32), s, v, q, n) }
        }
        #[inline(never)]
        #[track_caller]
        pub fn take(&mut self, k: &Address) -> Option<L1Map<Address, Time>> { unsafe { x_take(self, k, std::panic::Location::caller()) } }
    }
}

#[inline]
fn signers_of(state: &CStaking, owners: &'static BTreeSet<Address>) -> BTreeSet<Address> {
    owners.iter().filter_map(|o| state.signer_of(o)).collect()
}

#[inline(always)]
fn weighted(votes: L1Map<Address, Time>, weights: &L1Map<Address, Wei>) -> Vec<(Time, Wei)> {
    votes.into_iter().filter_map(|(v, t)| weights.get(&v).map(|w| (t, *w))).collect()
}
#[inline(always)]
fn median_until(votes: L1Map<Address, Time>, weights: &L1Map<Address, Wei>) -> Option<Time> {
    let mut rows = weighted(votes, weights);
    rows.sort();
    let mut total = Wei(0);
    for (_, w) in &rows { total = total + *w; }
    let mut sum = Wei(0);
    for (t, w) in rows {
        sum = sum + w;
        if sum * 2 >= total { return Some(t); }
    }
    None
}

impl CStaking {
    #[inline]
    fn weights(&self, chain: u8) -> Option<L1Map<Address, Wei>> {
        self.history.at(self.round).map(|r| unsafe { active_weights(r, chain, self) })
    }
    fn vote_to_jail(&mut self, chain: u8, signer: Address, target: Address, until: Time) {
        let mut found = false;
        for (_, r) in self.records.iter() {
            if r.signer == target { found = true; break; }
        }
        if !found {
            let _ = self.disabled.contains_key(&target);
            return;
        }
let Some(weights) = self.weights(chain) else { return };
let exempt = signers_of(self, unsafe { protected(chain) });
if !exempt.contains(&target) {
if self.tracker.add(target, Signers { first: Some(signer), second: None }, &until, &weights, &()).is_none() { return; }
let Some(votes) = self.tracker.take(&{target}) else { return };
let Some(m) = median_until(votes, &weights) else { return }; self.jail(chain, &target, Some(m));
}
    }
    #[unsafe(no_mangle)]
    pub fn jailing_action(&mut self, chain: u8, now: &Time, signer: Address, action: Action) -> Result<(), Error> {
        let _ = cached_arguments();
        match action {
            Action::Unjail => {
                if self.disabled.contains_key(&signer) { return Err(Error::Disabled); }
                if !self.jailed.contains(&signer) { return Ok(()); }
                    let exempt = signers_of(self, unsafe { protected(chain) }).contains(&signer);
                    if !exempt {
                        if let Some(&until) = self.jailed_until.get(&signer) {
                            if until > *now { return Err(Error::JailedUntil(until)); }
                        }
                        match callees::entry(&mut self.last_unjail, &signer) {
                            Entry::Occupied(mut last) => {
                                let t = *last.get();
                                if unsafe { add_seconds(&t, 300.0) } > *now { return Err(Error::UnjailCooldown); }
                                last.insert(*now);
                            }
                            Entry::Vacant(e) => { e.insert(*now); }
                        }
                    }
                    self.jailed.remove(&signer);
            }
            Action::SelfJail => self.jail(chain, &signer, None),
            Action::Vote { target, until } => self.vote_to_jail(chain, signer, target, until),
        }
        Ok(())
    }
}
/// Second callers. Build device.
pub mod users {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    #[inline(never)] pub fn a(t: &VecDeque<(Address, Retired)>, k: &Address) -> Result<usize, usize> { t.binary_search_by(|(x, _)| x.cmp(k)) }
    #[inline(never)] pub fn b(t: &VecDeque<(Address, Time)>, k: &Address) -> Result<usize, usize> { t.binary_search_by(|(x, _)| x.cmp(k)) }
    #[inline(never)] pub fn c<'a>(t: &'a BTreeMap<Address, Time>, k: &Address) -> Option<&'a Time> { t.get(k) }
    #[inline(never)] pub fn d<'a>(t: &mut btree_map::Iter<'a, Address, Record>) -> Option<(&'a Address, &'a Record)> { t.next() }
    #[inline(never)] pub fn e(t: &mut BTreeSet<Address>, k: &Address) -> bool { t.remove(k) }
    #[inline(never)] pub fn g<'a>(t: &'a mut L1Map<Address, Time>, k: Address) -> Entry<'a, Address, Time> { t.entry(k) }
    #[inline(never)] pub fn f(t: L1Map<Address, Time>, w: &L1Map<Address, Wei>) -> Vec<(Time, Wei)> { super::weighted(t, w) }
    #[inline(never)] pub fn h(t: BTreeSet<Address>) { drop(t) }
    #[inline(never)] pub fn i(t: BTreeMap<Address, Wei>) { drop(t) }
    #[inline(never)] pub fn j(t: Option<Votes<Address, Never, Time>>) { drop(t) }
}
