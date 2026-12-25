//! Daily change of the fee rates, #115 `0x54c6f10` and `0x54c7b10`.
use crate::wei::{Ntl, Wei};
use chrono::{NaiveDate, NaiveDateTime, Timelike};
use indexmap::IndexMap;
use node115_base::l1_map::L1Map;
use std::collections::{btree_map, vec_deque};
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}
pub type Token = u64;
const QUOTE: Token = 0;

/// Credits of one user in one token.
#[derive(Default)]
#[repr(C)]
pub struct Credits {
    pub extra: Wei,
    pub credited: Wei,
    reserved: u64,
    pub primary_paid: Wei,
    pub net: Wei,
    pub pending: Wei,
}

/// Adds one amount to another. Two reference parameters: inlined by LLVM they leave a scope marker in front of the
/// two loads, which keeps LLVM from hoisting the first of them out of the branch.
fn book(to: &mut Wei, from: &Wei) {
    *to += *from;
}

/// Fee state of one user, as in `0x3c1ae50`.
#[derive(Default)]
pub struct UserRow {
    referrer: Option<Address>,
    rates: Option<[u64; 15]>,
    volumes: L1Map<u64, u64>,
    since: Option<NaiveDate>,
    pub credits: L1Map<Token, Credits>,
}

#[repr(C)]
pub struct FeeTracker {
    schedule: [u64; 21],
    schedule_tail: u32,
    double: bool,
    pub users: IndexMap<Address, UserRow>,
    between: [u64; 19],
    accounts: Vec<[u64; 2]>,
    rest: [u64; 67],
}

/// Trading state of one book family.
#[repr(C)]
pub struct Spot {
    asset: Option<u64>,
    before: [u64; 160],
    pub daily: L1Map<u64, Ntl>,
    pub collected: L1Map<Token, Wei>,
}
impl Spot {
    /// `0x5b012a0`
    #[inline(never)]
    pub fn rolling_vlm(&self, day: NaiveDate, days: u32) -> Ntl {
        std::hint::black_box((self, day, days));
        std::hint::black_box(Ntl(0))
    }
    pub fn volume(&self) -> Option<Ntl> {
        let asset = self.asset?;
        self.daily.get(&asset).copied()
    }
}
#[repr(C)]
pub struct Dex {
    before: [u64; 10],
    id: u64,
    after: [u64; 151],
}
impl Dex {
    /// `0x5b015a0`
    #[inline(never)]
    pub fn rolling_vlm(&self, day: NaiveDate, days: u32) -> Ntl {
        std::hint::black_box((self, day, days));
        std::hint::black_box(Ntl(0))
    }
    #[inline]
    fn listed(&self) -> bool {
        matches!(self.id, 0 | 18 | 44 | 53 | 55 | 58 | 59 | 60 | 108 | 109)
    }
}

pub trait Layout {
    type Gap;
}
pub struct Plain;
pub struct Extended;
impl Layout for Plain {
    type Gap = [u64; 62];
}
impl Layout for Extended {
    type Gap = [u64; 428];
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    A,
    B,
    Test,
}
#[repr(C)]
pub struct Exchange<L: Layout> {
    before: [u64; 12],
    now: NaiveDateTime,
    between: [u64; 2],
    spot: Spot,
    gap: L::Gap,
    dexs: Vec<Dex>,
    pub fees: FeeTracker,
    tail: [u8; 2],
    chain: Chain,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Exchange<Plain>, now) == 0x60 && offset_of!(Exchange<Plain>, spot) == 0x80);
    assert!(offset_of!(Spot, daily) == 0x510 && size_of::<Dex>() == 0x510 && offset_of!(Dex, id) == 0x50);
    assert!(offset_of!(Exchange<Plain>, dexs) == 0x7c0 && offset_of!(Exchange<Extended>, dexs) == 0x1330);
    assert!(offset_of!(FeeTracker, double) == 0xac && offset_of!(FeeTracker, users) == 0xb0 && offset_of!(FeeTracker, accounts) == 0x190);
    assert!(offset_of!(Exchange<Plain>, chain) == 0xb9a && offset_of!(Exchange<Extended>, chain) == 0x170a);
    assert!(size_of::<UserRow>() == 0xe0 && size_of::<Change>() == 0x98);
};

/// New rates of one user.
#[repr(C)]
pub struct Change {
    settle: Option<bool>,
    day: Option<NaiveDate>,
    rates: [u64; 15],
    user: Address,
}

struct Env<'a, L: Layout> {
    state: &'a Exchange<L>,
    day: &'a NaiveDate,
    total: &'a Ntl,
    volume: &'a Option<Ntl>,
}
struct Rows<'a, L: Layout> {
    accounts: &'a [[u64; 2]],
    env: &'a Env<'a, L>,
}
/// `0x5b33240`: the parallel search for changes.
#[inline(never)]
fn collect_rows<L: Layout>(rows: Rows<'_, L>) -> Vec<(Address, Vec<Change>)> {
    std::hint::black_box((rows.accounts, rows.env));
    std::hint::black_box(Vec::new())
}
/// `0x4dbfd70`: sorts the rows into a map.
#[inline(never)]
fn into_map(rows: Vec<(Address, Vec<Change>)>) -> L1Map<Address, Vec<Change>> {
    if rows.len() > 64 {
        L1Map::Large(rows.into_iter().collect())
    } else {
        L1Map::Small(rows.into())
    }
}

/// `0x2d55bf0`: both steps in one function, as the copy `0x2bed270` calls them.
#[cfg(g1)]
#[inline(never)]
fn gather<L: Layout>(rows: Rows<'_, L>) -> L1Map<Address, Vec<Change>> {
    into_map(collect_rows(rows))
}

/// Owning iterator over a map.
pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
#[inline]
fn into_rows<K, V>(map: L1Map<K, V>) -> IntoIter<K, V> {
    match map {
        L1Map::Small(rows) => IntoIter::Small(rows.into_iter()),
        L1Map::Large(rows) => IntoIter::Large(rows.into_iter()),
    }
}
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(rows) => rows.next(),
        }
    }
}

impl<L: Layout> Exchange<L> {
    #[inline]
    fn due(&self, last: &NaiveDateTime) -> bool {
        if self.chain == Chain::Test {
            let minute = |t: &NaiveDateTime| t.hour() * 60 + t.minute();
            minute(last) != minute(&self.now)
        } else {
            last.date() < self.now.date()
        }
    }
    #[inline]
    fn counts(&self, dex: &Dex) -> bool {
        self.chain != Chain::Test || dex.listed()
    }

    fn changes(&self, day: &NaiveDate, total: &Ntl, volume: &Option<Ntl>) -> L1Map<Address, Vec<Change>> {
        let env = Env { state: self, day, total, volume };
        #[cfg(g1)]
        return gather(Rows { accounts: &self.fees.accounts, env: &env });
        #[cfg(not(g1))]
        into_map(collect_rows(Rows { accounts: &self.fees.accounts, env: &env }))
    }

    pub fn reassess_fees(&mut self, last: &NaiveDateTime) {
        let volume = self.spot.volume();
        if !self.due(last) {
            return;
        }
        let day = self.now.date();
        let total = {
            let mut total = self.spot.rolling_vlm(day, 14);
            if self.fees.double {
                total += total;
            }
            #[cfg(t2)]
            for dex in self.dexs.iter().filter(|dex| self.counts(dex)) {
                total += dex.rolling_vlm(day, 14);
            }
            #[cfg(t3)]
            self.dexs.iter().filter(|dex| self.counts(dex)).for_each(|dex| total += dex.rolling_vlm(day, 14));
            #[cfg(t4)]
            for dex in &self.dexs {
                if !self.counts(dex) {
                    continue;
                }
                let volume = dex.rolling_vlm(day, 14);
                total += volume;
            }
            #[cfg(not(any(t2, t3, t4)))]
            for dex in &self.dexs {
                if self.counts(dex) {
                    total += dex.rolling_vlm(day, 14);
                }
            }
            total
        };
        let map = self.changes(&day, &total, &volume);
        // The borrow keeps the map in a place of its own: its four words are then read before the test of the variant.
        #[cfg(not(s0))]
        let _seen = std::ptr::from_ref(&map);
        let changes = into_rows(map);
        let mut collected = Wei(0);
        for (_, rows) in changes {
            for change in rows {
                let user = self.fees.users.entry(change.user).or_default();
                user.rates = Some(change.rates);
                if let Some(credit) = change.settle {
                    let credits = user.credits.entry(QUOTE).or_default();
                    let pending = if credit {
                        book(&mut credits.credited, &credits.pending);
                        Wei(0)
                    } else {
                        credits.pending
                    };
                    credits.pending = Wei(0);
                    user.since = change.day;
                    collected += pending;
                }
            }
        }
        if collected != Wei(0) {
            *self.spot.collected.entry(QUOTE).or_default() += collected;
        }
    }
}

/// Second user of the user map.
pub fn remove(users: &mut IndexMap<Address, UserRow>, user: &Address) -> Option<UserRow> {
    users.swap_remove(user)
}
/// Third and fourth user of the user map: they keep its `find` and `Entry::or_default` functions of their own.
#[cfg(e1)]
pub fn enter(users: &mut IndexMap<Address, UserRow>, user: Address) {
    users.entry(user).or_default().rates = None;
}
#[cfg(e2)]
pub fn since(users: &mut IndexMap<Address, UserRow>, user: Address, day: Option<NaiveDate>) {
    users.entry(user).or_default().since = day;
}
