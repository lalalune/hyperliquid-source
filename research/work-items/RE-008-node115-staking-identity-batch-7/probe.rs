//! Independent Rust for node #115 FDE 0x4221510, which removes delegated wei
//! from a (user, validator) pair and refunds it. Names are ours.
//!
//! `take` has no `#[inline]` on purpose: LLVM must simplify it before it
//! inlines it, as in the node.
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
    fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { rows, at } => &mut rows[at].1,
            Self::Large(slot) => slot.into_mut(),
        }
    }
}
impl<'a, K: Ord, V> Vacant<'a, K, V> {
    #[inline]
    fn insert(self, value: V) -> &'a mut V {
        match self {
            Self::Small { rows, at, key } => {
                rows.insert(at, (key, value));
                &mut rows[at].1
            }
            Self::Large(slot) => slot.insert(value),
        }
    }
}
impl<'a, K: Ord, V> Entry<'a, K, V> {
    #[inline(never)]
    fn or_insert_with(self, make: impl FnOnce() -> V) -> &'a mut V {
        match self {
            Self::Occupied(slot) => slot.into_mut(),
            Self::Vacant(slot) => slot.insert(make()),
        }
    }
    #[inline(never)]
    fn or_default(self) -> &'a mut V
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
fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    black_box(key);
    rows.binary_search_by(|(k, _)| k.cmp(key))
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(rows) => {
                let at = search(rows, key).ok()?;
                rows.get_mut(at).map(|(_, v)| v)
            }
            Self::Large(rows) => rows.get_mut(key),
        }
    }
    /// Contract for the entry lookups.
    #[inline(never)]
    fn entry(&mut self, key: K) -> Entry<'_, K, V> {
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
    /// Contract for the removals.
    #[inline(never)]
    fn remove(&mut self, key: &K) -> Option<V> {
        black_box(&mut *self);
        match self {
            Self::Small(rows) => {
                let at = search(rows, key).ok()?;
                rows.remove(at).map(|(_, v)| v)
            }
            Self::Large(rows) => rows.remove(key),
        }
    }
    fn is_empty(&self) -> bool {
        match self {
            Self::Small(r) => r.is_empty(),
            Self::Large(r) => r.is_empty(),
        }
    }
}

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
    #[inline]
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
    #[inline]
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
pub struct Moment {
    day: i32,
    second: u32,
    nano: u32,
}
pub struct Delegation {
    wei: Wei,
    locked_until: Moment,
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
pub enum Rule {
    Checked { min_left: Wei },
    Unchecked,
}
/// `account` is the entry of the balance that receives the wei.
pub struct Undelegation<'a> {
    rule: Rule,
    account: Entry<'a, Address, Account>,
    wei: Wei,
    epoch: u64,
    now: Moment,
    user: Address,
    validator: Address,
}
#[repr(u16)]
pub enum UserError {
    Wide([u128; 6]) = 0,
    NotEnoughDelegated = 0x10d,
    Locked = 0x10e,
    BelowSelfDelegation = 0x145,
    Last = 0x1a1,
}
fn take(from: &mut Wei, wei: Wei) -> Wei {
    let before = *from;
    *from = before.minus(wei);
    Wei(before.0 - from.0)
}
impl Delegator {
    #[inline]
    fn debit(&mut self, wei: Wei, epoch: u64) {
        self.wei = self.wei.minus(wei);
        if epoch == self.epoch {
            self.epoch_min = self.epoch_min.min(self.wei);
        } else {
            self.epoch = epoch;
            self.epoch_min = self.wei;
        }
    }
}
impl Delegation {
    fn check(&self, wei: Wei, min_left: Wei, now: Moment) -> Result<(), UserError> {
        if self.locked_until > now {
            return Err(UserError::Locked);
        }
        if Wei(self.wei.0.saturating_sub(wei.0)) < min_left {
            return Err(UserError::BelowSelfDelegation);
        }
        Ok(())
    }
}
impl Delegations {
    #[unsafe(no_mangle)]
    pub fn undelegate(&mut self, request: Undelegation<'_>) -> Result<(), UserError> {
        let Undelegation {
            user,
            validator,
            wei,
            now,
            epoch,
            rule,
            account,
        } = request;
        let Some(rows) = self.by_user.get_mut(&user) else {
            return Err(UserError::NotEnoughDelegated);
        };
        let Entry::Occupied(row) = rows.entry(validator) else {
            return Err(UserError::NotEnoughDelegated);
        };
        let row = row.into_mut();
        if row.wei < wei {
            return Err(UserError::NotEnoughDelegated);
        }
        if let Rule::Checked { min_left } = rule {
            row.check(wei, min_left, now)?;
        }
        let account = account.or_default();
        let moved = take(&mut row.wei, wei);
        account.wei = account.wei.plus(moved);
        if row.wei.0 == 0 {
            rows.remove(&validator);
            if rows.is_empty() {
                self.by_user.remove(&user);
            }
        }
        let delegated = self.by_validator.entry(validator).or_default();
        delegated.total = delegated.total.minus(wei);
        let row = delegated.by_user.entry(user).or_insert_with(|| {
            black_box((&user, &validator));
            Delegator {
                wei: Wei(0),
                epoch_min: Wei(0),
                epoch,
            }
        });
        row.debit(wei, epoch);
        if row.wei.0 == 0 {
            delegated.by_user.remove(&user);
            if delegated.by_user.is_empty() {
                self.by_validator.remove(&validator);
            }
        }
        Ok(())
    }
}
/// Second callers, so the contracts keep their general signatures.
#[unsafe(no_mangle)]
pub fn keep<'a>(
    a: Entry<'a, Address, Account>,
    u: &'a mut L1Map<Address, L1Map<Address, Delegation>>,
    d: &'a mut L1Map<Address, Delegated>,
    k: Address,
    n: u64,
    i: &'a mut L1Map<Address, Delegation>,
    b: &'a mut L1Map<Address, Delegator>,
) -> bool {
    a.or_default();
    if let Small(r) = &*u {
        if search(r, &k).is_ok() {
            return true;
        }
    }
    u.remove(&k).is_some()
        | i.remove(&k).is_some()
        | matches!(i.entry(k), Entry::Occupied(_))
        | b.remove(&k).is_some()
        | (b.entry(k)
            .or_insert_with(|| Delegator {
                wei: Wei(n),
                epoch_min: Wei(1),
                epoch: 3,
            })
            .epoch
            == 3)
        | (d.entry(k).or_default().total.0 == 1)
        | { d.remove(&k).is_some() }
}
use L1Map::Small;
