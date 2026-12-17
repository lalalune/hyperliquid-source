//! Validator profile check, withdrawal queue insert and account lock.
//! Names are ours. Functions marked "contract" have opaque or stand-in bodies.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map, vec_deque};
use std::hint::black_box;
use std::num::NonZeroI32;
use std::time::Duration;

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
        if f == 0 { unsafe { _rjem_malloc(layout.size()) } } else { unsafe { _rjem_mallocx(layout.size(), f) } }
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

#[repr(u16)]
pub enum UserError {
    Wide([u128; 6]) = 0,
    Overflow = 0xc3,
    DuplicateIp = 0x133,
    DuplicateSigner = 0x134,
    SignerIsUser = 0x137,
    InsufficientBalance = 0x142,
    TooManyWithdrawals = 0x143,
    Last = 0x1a1,
}
fn ensure(ok: bool, error: UserError) -> Result<(), UserError> {
    if ok { Ok(()) } else { Err(error) }
}

// ---- Hybrid map: a sorted ring or a B-tree ----

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(rows) => tree_step(rows),
        }
    }
}
/// Contract.
#[inline(never)]
fn tree_step<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    rows.next()
}
/// Contract.
#[inline(never)]
fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

pub enum Occupied<'a, K, V> {
    Large(btree_map::OccupiedEntry<'a, K, V>),
    Small { rows: &'a mut VecDeque<(K, V)>, at: usize },
}
pub enum Vacant<'a, K, V> {
    Large(btree_map::VacantEntry<'a, K, V>),
    Small { key: K, rows: &'a mut VecDeque<(K, V)>, at: usize },
}
pub enum Entry<'a, K, V> {
    Vacant(Vacant<'a, K, V>),
    Occupied(Occupied<'a, K, V>),
}
impl<'a, K: Ord, V> Occupied<'a, K, V> {
    #[inline]
    fn get(&self) -> &V {
        match self {
            Self::Large(e) => e.get(),
            Self::Small { rows, at } => &rows[*at].1,
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
    #[inline]
    fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => search(rows, key).is_ok(),
            Self::Large(rows) => rows.contains_key(key),
        }
    }
    /// Contract.
    #[inline(never)]
    fn entry(&mut self, mut key: K) -> Entry<'_, K, V> {
        black_box(&mut key);
        match self {
            Self::Large(rows) => match rows.entry(key) {
                btree_map::Entry::Vacant(e) => Entry::Vacant(Vacant::Large(e)),
                btree_map::Entry::Occupied(e) => Entry::Occupied(Occupied::Large(e)),
            },
            Self::Small(rows) => match search(rows, &key) {
                Ok(at) => Entry::Occupied(Occupied::Small { rows, at }),
                Err(at) => Entry::Vacant(Vacant::Small { key, rows, at }),
            },
        }
    }
}
impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    /// Contract.
    #[inline(never)]
    fn or_default(self) -> &'a mut V {
        match self {
            Entry::Occupied(Occupied::Large(e)) => e.into_mut(),
            Entry::Occupied(Occupied::Small { rows, at }) => &mut rows[at].1,
            Entry::Vacant(Vacant::Large(e)) => e.insert(V::default()),
            Entry::Vacant(Vacant::Small { key, rows, at }) => {
                rows.insert(at, (key, V::default()));
                &mut rows[at].1
            }
        }
    }
}

// ---- Time, with the layout and limits of chrono ----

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
    #[inline]
    fn plus(&self, s: f64) -> Moment {
        let sum = self.checked_add(Delta::from_secs_f64(s));
        *sum.as_ref().unwrap_or(&MAX)
    }
}

// ---- Staking ----

#[repr(C)]
pub struct Profile {
    name: String,
    description: String,
    commission: u64,
    ip: [u8; 4],
    signer: Address,
    tail: [u8; 8],
}
#[derive(Default)]
pub struct Account {
    wei: u64,
    locked_until: Option<Moment>,
}
#[derive(Default)]
pub struct Pending {
    wei: u64,
    count: u64,
}
pub struct Withdrawal {
    wei: u64,
    user: Address,
}
#[repr(C)]
pub struct Queue {
    by_maturity: L1Map<Moment, Vec<Withdrawal>>,
    pending: L1Map<Address, Pending>,
}
#[repr(C)]
pub struct Staking {
    head: [u8; 0xd0],
    profiles: L1Map<Address, Profile>,
    middle: [u8; 0xf8],
    signers: L1Map<Address, [u64; 4]>,
    other: [u8; 0x20],
    accounts: L1Map<Address, Account>,
    queue: Queue,
}
#[repr(C)]
pub struct Options {
    head: [u64; 5],
    flag: u8,
    lock: bool,
}
const _: () = {
    assert!(std::mem::offset_of!(Staking, profiles) == 0xd0);
    assert!(std::mem::offset_of!(Staking, signers) == 0x1e8);
    assert!(std::mem::offset_of!(Staking, accounts) == 0x228);
    assert!(std::mem::offset_of!(Options, lock) == 0x29);
    assert!(size_of::<Profile>() == 0x58);
};

unsafe extern "Rust" {
    safe fn private_ip_users(chain: u8) -> &'static BTreeSet<Address>;
    safe fn validate_fields(profile: Profile, allow_private: bool, previous: Option<u64>) -> Result<Profile, UserError>;
    safe fn grow_one(rows: &mut Vec<Withdrawal>);
}

/// `Vec::push` with its growth path as a contract.
#[inline]
fn push_row(rows: &mut Vec<Withdrawal>, row: Withdrawal) {
    let n = rows.len();
    if n == rows.capacity() {
        grow_one(rows);
    }
    unsafe {
        rows.as_mut_ptr().add(n).write(row);
        rows.set_len(n + 1);
    }
}

impl Queue {
    #[unsafe(no_mangle)]
    #[inline(never)]
    fn enqueue(&mut self, chain: u8, user: Address, wei: u64, balance: u64, now: &Moment) -> Result<(), UserError> {
        let entry = self.pending.entry(user);
        match &entry {
            Entry::Occupied(e) => {
                let pending = e.get();
                if pending.count > 4 {
                    return Err(UserError::TooManyWithdrawals);
                }
                if pending.wei.checked_add(wei).is_none_or(|total| balance < total) {
                    return Err(UserError::InsufficientBalance);
                }
            }
            Entry::Vacant(_) => {
                if balance < wei {
                    return Err(UserError::InsufficientBalance);
                }
            }
        }
        let pending = entry.or_default();
        pending.wei = pending.wei.checked_add(wei).ok_or(UserError::Overflow)?;
        pending.count = pending.count.saturating_add(1);
        let delay = match chain {
            1 | 2 => 300.0,
            _ => 604800.0,
        };
        let at = now.plus(delay);
        push_row(self.by_maturity.entry(at).or_default(), Withdrawal { wei, user });
        Ok(())
    }
}

impl Staking {
    #[inline(never)]
    fn validate_profile(
        &self, chain: u8, user: &Address, profile: Profile, previous: Option<u64>,
    ) -> Result<Profile, UserError> {
        let profile = validate_fields(profile, private_ip_users(chain).contains(user), previous)?;
        for (other, row) in self.profiles.iter() {
            let other = *other;
            if other == *user {
                continue;
            }
            ensure(other != { profile.signer } && *user != { row.signer }, UserError::SignerIsUser)?;
            ensure(row.ip != profile.ip, UserError::DuplicateIp)?;
            ensure(row.signer != profile.signer, UserError::DuplicateSigner)?;
        }
        ensure(!self.signers.contains_key(&profile.signer), UserError::DuplicateSigner)?;
        Ok(profile)
    }
}

#[unsafe(no_mangle)]
pub fn lock_account(staking: &mut Staking, now: &Moment, chain: u8, user: Address, options: &Options) {
    if options.lock {
        let lockup = match chain {
            1 | 2 => 300.0,
            _ => 31_557_600.0,
        };
        staking.accounts.entry(user).or_default().locked_until = Some(now.plus(lockup));
    }
}

// ---- Callers that keep the contracts out of line ----

#[unsafe(no_mangle)]
pub fn keep_profile(s: &Staking, chain: u8, user: &Address, p: &Profile, previous: Option<u64>) -> u64 {
    let p = Profile { name: p.name.clone(), description: p.description.clone(), ..*p };
    match s.validate_profile(chain, user, p, previous) {
        Ok(p) => p.commission,
        Err(_) => 1,
    }
}
#[unsafe(no_mangle)]
pub fn keep_search(
    a: &mut btree_map::Iter<'static, Address, Profile>, b: &VecDeque<(Address, [u64; 4])>, k: &Address, p: Profile,
) -> bool {
    black_box(p);
    tree_step(a).is_some() && search(b, k).is_ok()
}
#[unsafe(no_mangle)]
pub fn keep_enqueue(q: &mut Queue, user: &Address, now: &Moment) -> bool {
    q.enqueue(1, *user, 2, 3, now).is_ok()
}
#[unsafe(no_mangle)]
pub fn keep_entries<'a>(
    q: &'a mut Queue, accounts: &'a mut L1Map<Address, Account>, user: Address, at: Moment,
) -> (&'a mut Pending, &'a mut Vec<Withdrawal>, &'a mut Account) {
    (q.pending.entry(user).or_default(), q.by_maturity.entry(at).or_default(), accounts.entry(user).or_default())
}
