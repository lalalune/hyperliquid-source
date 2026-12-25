// SPDX-License-Identifier: MIT
// Probe for the account side and its entry-value write. Only inferred fields
// that affect the observed offsets have names. The filler is opaque.
#[path = "hl_num.rs"]
pub mod hl_num;
use node115_overflow_event::overflow_event::{Kind, overflow_event};
#[derive(PartialEq, Eq, Clone, Copy)]
#[repr(u64)]
enum Direction {
    Buy,
    Sell,
    Flat,
}

use std::collections::{
    BTreeMap,
    btree_map::{Entry as BEntry, OccupiedEntry, VacantEntry},
};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};

use std::cell::Cell;

pub type Header = PerpMeta;
pub type Counts = L1Map<usize, SignedSz>;
pub type Notify = Users;
#[derive(PartialEq, Eq, PartialOrd, Ord, Copy, Clone)]
pub struct Account([u8; 20]);
impl Hash for Account {
    #[inline(always)]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}
#[derive(Clone, Copy)]
pub struct Stamp(u32, u32, u32);
impl Default for Stamp {
    fn default() -> Self {
        Self(0xf6401a, 0, 0)
    }
}
#[derive(Default)]
pub struct Collection {
    cash: i64,
    first: Book,
    time: Stamp,
    a: u64,
    b: u64,
    c: u64,
}
#[repr(C)]
pub struct State {
    pub header: Header,
    pub users: IndexMap<Account, Collection>,
    pub notify: Notify,
    pub count: Counts,
    pub nonempty: BTreeMap<Account, ()>,
    pub touched: BTreeMap<Account, ()>,
}
#[repr(C)]
pub struct Side {
    pub tag: u32,
    pub kind: u32,
    pub size: i64,
    pub opaque: [u64; 29],
    pub account: Cell<Account>,
    pub tail: [u8; 20],
}
#[repr(C)]
pub struct FillContext {
    pub a: Side,
    pub b: Side,
    pub asset: usize,
    pub price: u64,
    pub qty: u64,
    pub added: u64,
}
pub type Bundle<'a> = (&'a i64, &'a FillContext, &'a u8);

#[inline(never)]
pub fn writer(s: &mut State, selector: u32, fill: &FillContext) {
    // Selection consumes the entire dword. Signed-direction arithmetic
    // receives the low byte, including zero for selector 256.
    let direction = selector as u8;
    let side = if selector != 0 { &fill.b } else { &fill.a };
    let account = side.account.get();
    if side.tag != 1 {
        return;
    }
    let size = side.size;
    let row = s.users.entry(side.account.get()).or_default();
    let before = row.first.count;
    {
        let count = &mut s.count;
        let notify = &mut s.notify;
        let mut payload = Context {
            key: side.account.get().0,
            notify: None,
        };
        let asset = fill.asset;
        let bundle = (&size, fill, &direction);
        mark(&mut s.touched, side.account.get());
        payload.notify = Some(notify);
        fill_update(
            &mut row.first,
            asset,
            &s.header,
            Some(count),
            &mut payload,
            bundle,
        );
    }
    let after = row.first.count;
    if before != 0 {
        if after == 0 {
            s.nonempty.remove(&account);
        }
    } else if after != 0 {
        mark(&mut s.nonempty, side.account.get());
    }
}

fn mark(s: &mut BTreeMap<Account, ()>, k: Account) {
    if let BEntry::Vacant(v) = s.entry(k) {
        v.insert_entry(());
    }
}

// Other users of the same generic map operations affect inlining. None
// of these context functions is assigned a node address.
pub fn lookup(s: &State, k: Account) -> Option<&Collection> {
    s.users.get(&k)
}
pub fn hash_any(s: RandomState, key: &[u8; 8]) -> u64 {
    let mut h = s.build_hasher();
    h.write(key);
    h.finish()
}

#[inline(never)]
pub fn extra_entry(m: &mut IndexMap<Account, Collection>, k: Account) -> u64 {
    m.entry(k).or_default().first.count
}

#[inline(never)]
pub fn extra_put(e: VacantEntry<'_, Account, ()>) -> OccupiedEntry<'_, Account, ()> {
    e.insert_entry(())
}

#[inline(never)]
pub fn extra_remove(s: &mut BTreeMap<Account, ()>, k: &Account) -> bool {
    s.remove(k).is_some()
}

pub fn vacant_claim(
    e: indexmap::map::VacantEntry<'_, Account, Collection>,
    v: Collection,
) -> indexmap::map::OccupiedEntry<'_, Account, Collection> {
    e.insert_entry(v)
}
#[inline]
fn sign(x: i64) -> Direction {
    if x > 0 {
        Direction::Buy
    } else if x < 0 {
        Direction::Sell
    } else {
        Direction::Flat
    }
}
#[inline]
fn apply(row: &mut Position, (old, fill, direction): Bundle) {
    // The saved side size and the size in the position are different
    // operands. This closure writes the value at +0x30, leaving +0x10 alone.
    let old = *old;
    let side = sign(old);
    let qty = i64::try_from(fill.qty).unwrap();
    let neg = *direction != 0;
    let delta = if neg { -qty } else { qty };
    let new = match old.checked_add(delta) {
        Some(v) => v,
        None => {
            overflow_event(Kind::K0);
            old.saturating_add(delta)
        }
    };
    let next = sign(new);
    if next == Direction::Flat {
        row.extra = 0;
    } else if side != next {
        let value = if fill.price == 0 {
            Some(0)
        } else {
            fill.price
                .checked_mul(new.unsigned_abs())
                .filter(|v| *v < i64::MAX as u64)
        };
        row.extra = value.unwrap();
    // -i64::MIN is positive in the comparison's mathematical domain.
    // Short circuit before the negation to avoid a signed overflow.
    } else if (neg && old == i64::MIN) || (if neg { -old } else { old }) > 0 {
        let rhs = fill.added;
        let prev = row.extra;
        row.extra = match prev.checked_add(rhs) {
            Some(v) => v,
            None => {
                overflow_event(Kind::K0);
                prev.saturating_add(rhs)
            }
        };
    } else {
        let prev = i64::try_from(row.extra).unwrap();
        let ratio = if old == 0 {
            0.0
        } else {
            new as f64 / old as f64
        };
        row.extra = (hl_num::finite_clamp(prev as f64 * ratio, i64::MIN as f64, i64::MAX as f64)
            as i64)
            .max(0) as u64;
    }
}
#[inline(never)]
fn fill_update(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
    args: Bundle,
) {
    let entry = book.positions.entry(asset);
    let (row, old_size, old_divisor) = match entry {
        Entry::Occupied(_) => {
            let row = match entry {
                Entry::Occupied(map::OccupiedEntry::Small { map, idx }) => map::small_mut(map, idx),
                Entry::Occupied(map::OccupiedEntry::Large(e)) => e.into_mut(),
                Entry::Vacant(_) => unreachable!(),
            };
            let size = row.size;
            let divisor = row.divisor();
            (row, size, divisor)
        }
        Entry::Vacant(_) => (entry.or_insert_with(|| initial(asset, state)), 0, 0),
    };
    apply(row, args);
    let size = row.size;
    let current = row.divisor();
    resize(asset, old_size, size, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = notify::Address(ctx.key);
        if old_divisor == 0 || old_divisor != current {
            notify::update_leverage(sink, key, asset as u64, current)
        }
    }
}
