//! Fee ledger rows keyed by 20-byte address in `IndexMap<_, _, RandomState>`
//! (node #115: SipHash-1-3 hasher `0x4717440`, probe `0x3ee6280` / `0x3ee69c0`,
//! row strides 0x100 and 0x70).
//!
//! Layouts are observations from the vacant arms of `0x4717c50` / `0x4717fb0`
//! (default row images) and from the readers `0x3c18260` / `0x3c1a3f0`; type
//! and field names are inferences.
use indexmap::IndexMap;
use std::collections::hash_map::RandomState;
use hl_cl_fees_ext::l1_map::L1Map;
use crate::qtys::{Ntl, Vlm};
use std::hint::black_box;
use std::num::NonZeroU32;

pub type Address = [u8; 20];

/// Optional 0x48-byte tier block: 0x40 bytes of words and a `u32` selector
/// whose zero value encodes "absent" (observed at `0x3c182e2`: the 0x40 bytes
/// are only copied when the `u32` at +0x70 of the row is non-zero).
#[derive(Clone)]
pub struct TierTable {
    pub vals: [u64; 8],
    pub kind: NonZeroU32,
}

/// 0x78-byte schedule image: five words, the optional tier block, one `f64`.
#[derive(Clone)]
pub struct FeeSchedule {
    pub rates: [u64; 5],
    pub tiers: Option<TierTable>,
    pub scale: f64,
}

/// Value of the row's second map: an `Ntl` total at +0 and a volume total at +8.
#[derive(Default)]
pub struct KeyTotals {
    pub ntl: Ntl,
    pub vlm: Vlm,
}

/// Per-user volume totals (value of the `L1Map` at `+0x138`; its key map is at +0).
#[derive(Default)]
pub struct UserVlm {
    pub by_key: L1Map<u64, Vlm>,
}

/// 0xe0-byte row of the map at `+0xb0` (bucket stride 0x100, key at +0xe8).
/// Default image (vacant arm of `0x4717c50` / `0x4718060`): tag word 0 at
/// +0x00, empty maps `{0, 8, 0, 0}` at +0x80 and +0xa0, `u32` 0 at +0xc0,
/// one-byte `None` at +0xc4. The declaration order is the one whose derived
/// `Default` reproduces the store order of that arm (six other orders do not).
#[derive(Default)]
pub struct UserFeeRow {
    pub referrer: Option<Address>,
    pub schedule: Option<FeeSchedule>,
    pub by_day: L1Map<u64, u64>,
    pub count: u32,
    pub by_key: L1Map<u64, KeyTotals>,
}

/// 0x50-byte row of the map at `+0x370` (bucket stride 0x70, key at +0x58).
#[derive(Default)]
pub struct UserWeiRow {
    pub a: L1Map<u64, u64>,
    pub b: L1Map<u64, u64>,
    pub x: u64,
    pub y: u64,
}

pub type FeeRows = IndexMap<Address, UserFeeRow, RandomState>;
pub type WeiRows = IndexMap<Address, UserWeiRow, RandomState>;

#[inline(never)]
pub fn fee_row_a<'a>(rows: &'a mut FeeRows, user: &Address) -> &'a mut UserFeeRow {
    rows.entry(*user).or_default()
}

#[inline(never)]
pub fn fee_row_count(rows: &mut FeeRows, user: &Address) -> u32 {
    let row = rows.entry(*user).or_default();
    row.count += 1;
    row.count
}

#[inline(never)]
pub fn fee_row_referrer(rows: &mut FeeRows, user: &Address, r: &Address) {
    rows.entry(*user).or_default().referrer = Some(*r);
}

#[inline(never)]
pub fn fee_row_insert(rows: &mut FeeRows, user: &Address, row: UserFeeRow) -> bool {
    match rows.entry(*user) {
        indexmap::map::Entry::Occupied(_) => false,
        indexmap::map::Entry::Vacant(v) => {
            v.insert(row);
            true
        }
    }
}

#[inline(never)]
pub fn wei_row_a<'a>(rows: &'a mut WeiRows, user: &Address) -> &'a mut UserWeiRow {
    rows.entry(*user).or_default()
}

#[inline(never)]
pub fn wei_row_x(rows: &mut WeiRows, user: &Address, x: u64) {
    rows.entry(*user).or_default().x = x;
}

#[inline(never)]
pub fn wei_row_y(rows: &mut WeiRows, user: &Address) -> u64 {
    rows.entry(*user).or_default().y
}

#[inline(never)]
pub fn wei_row_insert(rows: &mut WeiRows, user: &Address, row: UserWeiRow) -> bool {
    match rows.entry(*user) {
        indexmap::map::Entry::Occupied(_) => false,
        indexmap::map::Entry::Vacant(v) => {
            v.insert(row);
            true
        }
    }
}

/// Fee state: four base words at +0x68, the row map at +0xb0.
#[repr(C)]
pub struct FeeTracker {
    pub pad0: [u8; 0x68],
    pub base: [u64; 4],
    pub pad1: [u8; 0x28],
    pub rows: FeeRows,
    pub pad2: [u8; 0x40],
    pub user_vlm: L1Map<Address, UserVlm>,
}

const ALL_FF: Address = [0xff; 20];
const ALL_FE: Address = [0xfe; 20];

#[inline(never)]
pub fn schedule_for_t3c18260_a(t: &FeeTracker, user: &Address) -> FeeSchedule {
    if *user == ALL_FF || *user == ALL_FE {
        return FeeSchedule { rates: [0; 5], tiers: None, scale: 0.0 };
    }
    match t.rows.get(user).and_then(|row| row.schedule.as_ref()) {
        Some(s) => s.clone(),
        None => FeeSchedule { rates: [t.base[0], t.base[1], t.base[2], t.base[3], 0], tiers: None, scale: 1.0 },
    }
}

#[inline(never)]
pub fn schedule_for_t3c18260_b(t: &FeeTracker, user: &Address) -> FeeSchedule {
    if *user == ALL_FF || *user == ALL_FE {
        return FeeSchedule { rates: [0; 5], tiers: None, scale: 0.0 };
    }
    if let Some(row) = t.rows.get(user) {
        if let Some(s) = &row.schedule {
            return s.clone();
        }
    }
    FeeSchedule { rates: [t.base[0], t.base[1], t.base[2], t.base[3], 0], tiers: None, scale: 1.0 }
}

#[inline(never)]
pub fn schedule_for_t3c18260_c(t: &FeeTracker, user: &Address) -> FeeSchedule {
    if user == &ALL_FF || user == &ALL_FE {
        return FeeSchedule { rates: [0; 5], tiers: None, scale: 0.0 };
    }
    t.rows
        .get(user)
        .and_then(|row| row.schedule.clone())
        .unwrap_or_else(|| FeeSchedule { rates: [t.base[0], t.base[1], t.base[2], t.base[3], 0], tiers: None, scale: 1.0 })
}

/// Extra `IndexMap::get` users (the node has many; keeps it out of line).
#[inline(never)]
pub fn row_count(t: &FeeTracker, user: &Address) -> u32 {
    t.rows.get(user).map_or(0, |r| r.count)
}

#[inline(never)]
pub fn row_referrer(t: &FeeTracker, user: &Address) -> Option<Address> {
    t.rows.get(user).and_then(|r| r.referrer)
}

#[inline(never)]
pub fn anchor() {
    black_box(fee_row_a as for<'a> fn(&'a mut FeeRows, &Address) -> &'a mut UserFeeRow);
    black_box(fee_row_count as fn(&mut FeeRows, &Address) -> u32);
    black_box(fee_row_referrer as fn(&mut FeeRows, &Address, &Address));
    black_box(fee_row_insert as fn(&mut FeeRows, &Address, UserFeeRow) -> bool);
    black_box(schedule_for_t3c18260_a as fn(&FeeTracker, &Address) -> FeeSchedule);
    black_box(schedule_for_t3c18260_b as fn(&FeeTracker, &Address) -> FeeSchedule);
    black_box(schedule_for_t3c18260_c as fn(&FeeTracker, &Address) -> FeeSchedule);
    black_box(row_count as fn(&FeeTracker, &Address) -> u32);
    black_box(row_referrer as fn(&FeeTracker, &Address) -> Option<Address>);
    black_box(wei_row_a as for<'a> fn(&'a mut WeiRows, &Address) -> &'a mut UserWeiRow);
    black_box(wei_row_x as fn(&mut WeiRows, &Address, u64));
    black_box(wei_row_y as fn(&mut WeiRows, &Address) -> u64);
    black_box(wei_row_insert as fn(&mut WeiRows, &Address, UserWeiRow) -> bool);
}
