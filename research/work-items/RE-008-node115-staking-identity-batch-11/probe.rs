//! Adds delegated wei to a (user, validator) pair. Names are ours.
//!
//! `l1_map` is a module so that it compiles in its own codegen unit and is
//! inlined at ThinLTO time, like the node's separate map crate. Functions
//! marked "contract" have stand-in bodies.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

pub mod l1_map {
    use super::*;
    /// Sorted ring while small, B-tree once large.
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K, V> Default for L1Map<K, V> {
        fn default() -> Self {
            Self::Small(VecDeque::new())
        }
    }
    pub enum Occupied<'a, K, V> {
        Small {
            rows: &'a mut VecDeque<(K, V)>,
            at: usize,
        },
        Large(btree_map::OccupiedEntry<'a, K, V>),
    }
    pub enum Vacant<'a, K, V> {
        Small {
            rows: &'a mut VecDeque<(K, V)>,
            at: usize,
            key: K,
        },
        Large(btree_map::VacantEntry<'a, K, V>),
    }
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    impl<'a, K: Ord, V> Occupied<'a, K, V> {
        #[inline]
        pub fn into_mut(self) -> &'a mut V {
            match self {
                Self::Small { rows, at } => &mut rows[at].1,
                Self::Large(slot) => slot.into_mut(),
            }
        }
    }
    impl<'a, K: Ord, V> Vacant<'a, K, V> {
        pub fn insert_entry(self, value: V) -> Occupied<'a, K, V> {
            match self {
                Self::Small { rows, at, key } => {
                    rows.insert(at, (key, value));
                    Occupied::Small { rows, at }
                }
                Self::Large(slot) => Occupied::Large(slot.insert_entry(value)),
            }
        }
        #[inline]
        pub fn insert(self, value: V) -> &'a mut V {
            self.insert_entry(value).into_mut()
        }
    }
    impl<'a, K: Ord, V> Entry<'a, K, V> {
        #[inline(never)]
        pub fn or_default(self) -> &'a mut V
        where
            V: Default,
        {
            match self {
                Self::Occupied(slot) => slot.into_mut(),
                Self::Vacant(slot) => slot.insert(V::default()),
            }
        }
    }
    /// Contract for 0x4551930. It must not look read-only to the caller.
    #[inline(never)]
    pub fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        black_box(key);
        rows.binary_search_by(|(k, _)| k.cmp(key))
    }
    impl<K: Ord, V> L1Map<K, V> {
        /// Contract for the entry lookups.
        #[inline(never)]
        pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
            black_box(&mut *self);
            match self {
                Self::Small(rows) => match search(rows, &key) {
                    Ok(at) => Entry::Occupied(Occupied::Small { rows, at }),
                    Err(at) => Entry::Vacant(Vacant::Small { rows, at, key }),
                },
                Self::Large(rows) => match rows.entry(key) {
                    btree_map::Entry::Occupied(slot) => Entry::Occupied(Occupied::Large(slot)),
                    btree_map::Entry::Vacant(slot) => Entry::Vacant(Vacant::Large(slot)),
                },
            }
        }
    }
}
use l1_map::*;
#[repr(C)]
pub struct CodeLine {
    file: &'static str,
    line: u32,
}
/// The overflow reporter at 0x4524e40, called through a pointer slot.
unsafe extern "Rust" {
    fn report(severity: u8, at: &CodeLine);
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Wei(u64);
impl Wei {
    fn minus(self, rhs: Wei) -> Wei {
        match self.0.checked_sub(rhs.0) {
            Some(x) => Wei(x),
            None => {
                unsafe {
                    report(
                        0,
                        &CodeLine {
                            file: "l1/src/qtys/impl_wei.rs",
                            line: 6,
                        },
                    )
                };
                Wei(0)
            }
        }
    }
    fn plus(self, rhs: Wei) -> Wei {
        match self.0.checked_add(rhs.0) {
            Some(x) => Wei(x),
            None => {
                unsafe {
                    report(
                        0,
                        &CodeLine {
                            file: "l1/src/qtys/mod.rs",
                            line: 835,
                        },
                    )
                };
                Wei(self.0.saturating_add(rhs.0))
            }
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date(std::num::NonZeroI32);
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
    safe fn secs_f64(s: f64) -> std::time::Duration;
    safe fn time_add(t: &Time, d: Delta) -> (Time, i64);
    safe fn date_add(d: Date, n: i32) -> Option<Date>;
}
impl Delta {
    const MAX: Delta = Delta {
        secs: i64::MAX / 1000,
        nanos: 807_000_000,
    };
    const MIN: Delta = Delta {
        secs: -i64::MAX / 1000 - 1,
        nanos: 193_000_000,
    };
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
        Some(Delta {
            secs,
            nanos: nanos as i32,
        })
    }
    #[inline]
    fn nanoseconds(n: i64) -> Self {
        Delta {
            secs: n.div_euclid(1_000_000_000),
            nanos: n.rem_euclid(1_000_000_000) as i32,
        }
    }
    #[inline]
    fn try_seconds(s: i64) -> Option<Self> {
        Delta::new(s, 0)
    }
}
const MAX: Moment = Moment {
    date: Date(std::num::NonZeroI32::new(262_142 << 13 | 365 << 4 | 14).unwrap()),
    time: Time {
        secs: 86399,
        frac: 999_999_999,
    },
};
impl Delta {
    #[inline]
    fn num_seconds(&self) -> i64 {
        if self.secs < 0 && self.nanos > 0 {
            self.secs + 1
        } else {
            self.secs
        }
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
    #[inline]
    fn plus(&self, s: f64) -> Moment {
        let r = self.checked_add(from_secs(s));
        *r.as_ref().unwrap_or(&MAX)
    }
}
#[inline]
fn from_secs(s: f64) -> Delta {
    let n = secs_f64(s).as_nanos().min(i64::MAX as u128) as i64;
    Delta::nanoseconds(n)
}
pub struct Delegation {
    locked_until: Moment,
    wei: Wei,
}
/// The meaning of `last` is unknown; only its layout is used.
#[repr(C)]
#[derive(Default)]
pub struct Account {
    wei: Wei,
    last: Option<Moment>,
}
pub struct Delegator {
    wei: Wei,
    epoch_min: Wei,
    epoch: u64,
}
#[derive(Default)]
pub struct Delegated {
    by_user: L1Map<Address, Delegator>,
    total: Wei,
}
pub struct Delegations {
    by_user: L1Map<Address, L1Map<Address, Delegation>>,
    by_validator: L1Map<Address, Delegated>,
}

pub struct Request<'a> {
    account: Entry<'a, Address, Account>,
    wei: Wei,
    epoch: u64,
    balance: Wei,
    now: Moment,
    user: Address,
    validator: Address,
    keep_lock: bool,
    chain: Chain,
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
#[repr(u16)]
pub enum UserError {
    Wide([u128; 6]) = 0,
    Insufficient = 0x10b,
    Last = 0x1a1,
}
impl Chain {
    #[inline]
    fn lockup(self) -> f64 {
        match self {
            Chain::Local => 604800.0,
            Chain::Sandbox => 120.0,
            Chain::Testnet => 120.0,
            Chain::Mainnet => 86400.0,
        }
    }
}
impl Delegations {
    #[unsafe(no_mangle)]
    pub fn delegate(&mut self, request: Request<'_>) -> Result<(), UserError> {
        let Request {
            chain,
            user,
            validator,
            ..
        } = request;
        let Request {
            wei,
            epoch,
            balance,
            account,
            keep_lock,
            ref now,
            ..
        } = request;
        if balance < wei {
            return Err(UserError::Insufficient);
        }
        let account = account.or_default();
        account.wei = account.wei.minus(wei);
        let secs = chain.lockup();
        self.add(user, validator, wei, epoch, keep_lock, now, secs);
        Ok(())
    }
    fn add(
        &mut self,
        user: Address,
        validator: Address,
        wei: Wei,
        epoch: u64,
        keep_lock: bool,
        now: &Moment,
        secs: f64,
    ) {
        let rows = self.by_user.entry(user).or_default();
        match rows.entry(validator) {
            Entry::Occupied(row) => {
                let row = row.into_mut();
                row.wei = row.wei.plus(wei);
                row.locked_until = if keep_lock {
                    row.locked_until
                } else {
                    now.plus(secs)
                };
            }
            Entry::Vacant(slot) => {
                let locked_until = if keep_lock { *now } else { now.plus(secs) };
                slot.insert(Delegation { wei, locked_until });
            }
        }
        let delegated = self.by_validator.entry(validator).or_default();
        delegated.total = delegated.total.plus(wei);
        match delegated.by_user.entry(user) {
            Entry::Occupied(row) => {
                let row = row.into_mut();
                if epoch != row.epoch {
                    row.epoch = epoch;
                    row.epoch_min = row.wei;
                }
                row.wei = row.wei.plus(wei);
            }
            Entry::Vacant(slot) => {
                slot.insert(Delegator {
                    wei,
                    epoch_min: Wei(0),
                    epoch,
                });
            }
        }
    }
}
#[unsafe(no_mangle)]
pub fn keep<'a>(
    a: Entry<'a, Address, Account>,
    u: &'a mut L1Map<Address, L1Map<Address, Delegation>>,
    d: &'a mut L1Map<Address, Delegated>,
    k: Address,
    i: &'a mut L1Map<Address, Delegation>,
    b: &'a mut L1Map<Address, Delegator>,
) -> bool {
    a.or_default();
    i.entry(k);
    b.entry(k);
    u.entry(k).or_default();
    d.entry(k).or_default().total.0 == 1
}
