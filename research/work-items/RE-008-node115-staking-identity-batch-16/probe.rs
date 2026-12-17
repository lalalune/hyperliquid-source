//! Stand-in source for the #115 proposal submission function. Types and names are ours.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct ProposalId([u8; 32]);

pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K, V> Default for L1Map<K, V> {
        fn default() -> Self {
            Self::Small(VecDeque::new())
        }
    }
    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(r) => r.next().map(|(k, v)| (k, v)),
                Self::Large(r) => r.next(),
            }
        }
        #[inline]
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Small(r) => r.size_hint(),
                Self::Large(r) => r.size_hint(),
            }
        }
        /// Contract.
        #[inline(never)]
        fn fold<B, F: FnMut(B, Self::Item) -> B>(self, init: B, mut f: F) -> B {
            let mut a = init;
            match self {
                Self::Small(r) => {
                    for (k, v) in r {
                        a = f(a, (k, v))
                    }
                }
                Self::Large(r) => {
                    for x in r {
                        a = f(a, x)
                    }
                }
            }
            a
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                Self::Small(d) => Iter::Small(d.iter()),
                Self::Large(m) => Iter::Large(m.iter()),
            }
        }
        #[inline]
        pub fn contains_key(&self, k: &K) -> bool {
            match self {
                Self::Small(d) => position(d, k).is_ok(),
                Self::Large(m) => m.contains_key(k),
            }
        }
    }
    fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
}

pub mod float {
    const TOP: f64 = 18446744073709551616.0;
    pub fn to_u64(x: f64) -> u64 {
        bound(x) as u64
    }
    fn bound(x: f64) -> f64 {
        if !x.is_finite() {
            return 0.0;
        }
        if x < 0.0 || x > TOP {
            return x.clamp(0.0, TOP);
        }
        x
    }
}

pub mod wei {
    use super::float::to_u64;
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
    pub struct Wei(pub u64);
    impl Wei {
        pub fn part(self, f: f64) -> Wei {
            Wei(to_u64(self.0 as f64 * f))
        }
    }
}

pub mod terms {
    /// Meanings of the four kinds are unknown.
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Kind {
        K0,
        K1,
        K2,
        K3,
    }
    impl Kind {
        /// Share of the base stake needed for a quorum.
        pub fn quorum_share(self) -> f64 {
            match self {
                Kind::K0 => 0.05,
                Kind::K1 => 0.1,
                Kind::K2 => 0.05,
                Kind::K3 => 0.1,
            }
        }
        /// Voting period in seconds.
        pub fn period(self, chain: u8) -> f64 {
            let mut secs = 518400.0;
            if matches!(chain, 1 | 2) {
                secs = if self == Kind::K0 { 120.0 } else { 300.0 };
            } else if self == Kind::K0 {
                secs = 86400.0;
            }
            secs
        }
    }
}

pub mod time {
    use std::{num::NonZeroI32, time::Duration};
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Date(NonZeroI32);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Time {
        secs: u32,
        frac: u32,
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Moment {
        date: Date,
        time: Time,
    }
    pub struct Delta {
        secs: i64,
        nanos: i32,
    }
    unsafe extern "Rust" {
        safe fn secs_f64(s: f64) -> Duration;
        safe fn time_add(t: &Time, d: Delta) -> (Time, i64);
        safe fn date_add(d: Date, n: i32) -> Option<Date>;
    }
    const MAX: Moment = Moment {
        date: Date(NonZeroI32::new(262_142 << 13 | 365 << 4 | 14).unwrap()),
        time: Time { secs: 86399, frac: 999_999_999 },
    };
    impl Delta {
        const MAX: Delta = Delta { secs: i64::MAX / 1000, nanos: 807_000_000 };
        const MIN: Delta = Delta { secs: -i64::MAX / 1000 - 1, nanos: 193_000_000 };
        #[inline]
        fn new(secs: i64, nanos: u32) -> Option<Self> {
            if secs < Self::MIN.secs
                || secs > Self::MAX.secs
                || nanos >= 1_000_000_000
                || (secs == Self::MAX.secs && nanos > Self::MAX.nanos as u32)
                || (secs == Self::MIN.secs && nanos < Self::MIN.nanos as u32)
            {
                return None;
            }
            Some(Delta { secs, nanos: nanos as i32 })
        }
        #[inline]
        fn try_seconds(s: i64) -> Option<Self> {
            Delta::new(s, 0)
        }
        #[inline]
        fn nanoseconds(n: i64) -> Self {
            Delta { secs: n.div_euclid(1_000_000_000), nanos: n.rem_euclid(1_000_000_000) as i32 }
        }
        #[inline]
        fn from_secs_f64(s: f64) -> Self {
            Delta::nanoseconds(secs_f64(s).as_nanos().min(i64::MAX as u128) as i64)
        }
        #[inline]
        fn num_seconds(&self) -> i64 {
            if self.secs < 0 && self.nanos > 0 { self.secs + 1 } else { self.secs }
        }
        #[inline]
        fn num_days(&self) -> i64 {
            self.num_seconds() / 86400
        }
    }
    impl Date {
        #[inline]
        fn checked_add(self, d: Delta) -> Option<Date> {
            let days = d.num_days();
            if days < i32::MIN as i64 || days > i32::MAX as i64 {
                return None;
            }
            date_add(self, days as i32)
        }
    }
    impl Moment {
        fn checked_add(self, d: Delta) -> Option<Moment> {
            let (time, rest) = time_add(&self.time, d);
            let rest = Delta::try_seconds(rest)?;
            let date = self.date.checked_add(rest)?;
            Some(Moment { date, time })
        }
        /// Saturates at `MAX`.
        pub fn plus(&self, s: f64) -> Moment {
            let sum = self.checked_add(Delta::from_secs_f64(s));
            *sum.as_ref().unwrap_or(&MAX)
        }
    }
}

pub mod governance {
    use super::{Address, ProposalId, l1_map::L1Map, terms::Kind, time::Moment, wei::Wei};
    use std::hint::black_box;

    #[repr(u16)]
    pub enum UserError {
        Wide([u128; 6]) = 0,
        Title = 0x10f,
        Description = 0x110,
        Stake = 0x111,
        Exists = 0x112,
        TooMany = 0x113,
        Last = 0x1a1,
    }
    #[repr(C)]
    pub struct Request {
        title: String,
        description: String,
        id: ProposalId,
        base: Wei,
        now: Moment,
        user: Address,
        chain: u8,
        kind: Kind,
    }
    pub struct Proposal {
        title: String,
        description: String,
        end: Moment,
        votes: L1Map<Address, [u64; 2]>,
        user: Address,
        quorum: Wei,
        kind: Kind,
    }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 30],
        delegations: [u64; 8],
        proposals: L1Map<ProposalId, Proposal>,
    }
    unsafe extern "Rust" {
        safe fn delegated(s: &[u64; 8], user: Address) -> Wei;
    }
    impl L1Map<ProposalId, Proposal> {
        /// Contract. Here, not in `l1_map`, so that the caller sees the key is only read.
        #[inline(never)]
        fn put(&mut self, id: ProposalId, p: Proposal) -> Option<Proposal> {
            let row = black_box((id.0, p));
            black_box(&mut *self);
            black_box(Some(row.1))
        }
    }
    /// More users of the proposal's drop glue, which keep it out of line.
    #[unsafe(no_mangle)]
    pub fn keep_drop_all(x: Vec<Proposal>) {
        drop(x)
    }
    #[unsafe(no_mangle)]
    pub fn keep_drop_one(x: Option<Proposal>) {
        drop(x)
    }
    #[unsafe(no_mangle)]
    pub fn keep_drop_set(x: &mut Proposal, y: Proposal) {
        *x = y
    }

    impl Staking {
        #[unsafe(no_mangle)]
        pub fn propose(&mut self, r: Request) -> Result<(), UserError> {
            let Request { chain, user, id, title, description, kind, base, .. } = r;
            if title.is_empty() || title.len() > 50 {
                return Err(UserError::Title);
            }
            if description.is_empty() || description.len() > 1000 {
                return Err(UserError::Description);
            }
            if delegated(&self.delegations, user) < Wei(1_000_000_000) {
                return Err(UserError::Stake);
            }
            if self.proposals.contains_key(&id) {
                return Err(UserError::Exists);
            }
            if self.proposals.iter().filter(|(_, p)| p.user == user).count() >= 3 {
                return Err(UserError::TooMany);
            }
            self.proposals.put(
                id,
                Proposal {
                    title,
                    description,
                    end: r.now.plus(kind.period(chain)),
                    votes: L1Map::default(),
                    user,
                    quorum: base.part(kind.quorum_share()),
                    kind,
                },
            );
            Ok(())
        }
    }
}
