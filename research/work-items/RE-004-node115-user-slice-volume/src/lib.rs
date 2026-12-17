//! Scaled volume over a list of user records, #115 `0x543e100` and `0x543dc50`.
//! The two bodies differ only in the perp list offset selected by `GAP`.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    // Inlining puts the body beside the map hash, as a derived impl would be.
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

/// `flag` stands for a byte with invalid values in the first part of the row,
/// which puts the row before the stored hash.
#[repr(C)]
#[derive(Default)]
pub struct PerpVolume {
    flag: bool,
    before: [u64; 9],
    pub scaled: u64,
    pub raw: u64,
    after: [u64; 3],
}

#[repr(C)]
#[derive(Default)]
pub struct SpotVolume {
    before: [u64; 8],
    pub scaled: u64,
    pub raw: u64,
}

static EMPTY_PERP: LazyLock<PerpVolume> = LazyLock::new(PerpVolume::default);
static EMPTY_SPOT: LazyLock<SpotVolume> = LazyLock::new(SpotVolume::default);

#[repr(C)]
pub struct PerpVenue {
    before: [u64; 12],
    pub users: IndexMap<Address, PerpVolume>,
    after: [u64; 141],
}

#[repr(C)]
pub struct VolumeMaps<const GAP: usize> {
    before: [u64; 126],
    pub spot: IndexMap<Address, SpotVolume>,
    between: [u64; GAP],
    pub perps: Vec<PerpVenue>,
}

#[repr(C)]
pub struct Record {
    before: [u64; 3],
    pub user: Address,
    after: [u32; 5],
}

/// Local diagnostic for the target's returning overflow hook.
#[cold]
#[inline(never)]
#[track_caller]
pub fn report_overflow(kind: u8) {
    eprintln!("volume overflow {kind} at {}", std::panic::Location::caller());
}

#[inline(always)]
#[track_caller]
fn add(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            report_overflow(0);
            a.saturating_add(b)
        }
    }
}

// Both perp additions use the same impl_ntl.rs diagnostic location.
#[inline(always)]
fn add_notional(a: u64, b: u64) -> u64 {
    add(a, b)
}

#[inline(never)]
fn spot_user<'a>(map: &'a IndexMap<Address, SpotVolume>, user: &Address) -> Option<&'a SpotVolume> {
    map.get(user)
}

#[inline(always)]
fn fold<const GAP: usize>(maps: &VolumeMaps<GAP>, user: &Address, spot_key: &Address) -> (u64, u64) {
    let (mut scaled, mut raw) = (0, 0);
    for venue in &maps.perps {
        // Each lookup takes its own copy of the address.
        let row = venue.users.get(&{ *user }).unwrap_or(&EMPTY_PERP);
        let (a, b) = (row.scaled, row.raw);
        scaled = add_notional(scaled, a);
        raw = add_notional(raw, b);
    }
    let spot = spot_user(&maps.spot, spot_key).unwrap_or(&EMPTY_SPOT);
    let (a, b) = (spot.scaled, spot.raw);
    (add(scaled, a), add(raw, b))
}

#[inline(always)]
fn accumulate<const GAP: usize>(maps: &VolumeMaps<GAP>, seed: u64, user: &Address) -> u64 {
    let user = *user;
    let spot_key = user;
    // The raw total is discarded, but its carry is still reported.
    let (scaled, _) = fold(maps, &user, &spot_key);
    add(seed, scaled)
}

#[inline(always)]
fn users<const GAP: usize>(rows: Option<&Vec<Record>>, seed: u64, maps: &&VolumeMaps<GAP>) -> u64 {
    rows.into_iter().flatten().fold(seed, |total, row| accumulate(*maps, total, &row.user))
}

/// Perp list pointer at +0x7c8.
pub fn users_compact(rows: Option<&Vec<Record>>, seed: u64, maps: &&VolumeMaps<113>) -> u64 {
    users(rows, seed, maps)
}

/// Perp list pointer at +0x1338.
pub fn users_extended(rows: Option<&Vec<Record>>, seed: u64, maps: &&VolumeMaps<479>) -> u64 {
    users(rows, seed, maps)
}

/// A second user of the perp map keeps its hash and find bodies out of line.
/// This is a build condition, not a reconstructed function.
pub fn remove(map: &mut IndexMap<Address, PerpVolume>, user: &Address) -> bool {
    map.swap_remove(user).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!((size_of::<PerpVenue>(), offset_of!(PerpVenue, users)), (0x510, 0x60));
        assert_eq!((offset_of!(PerpVolume, scaled), offset_of!(PerpVolume, raw)), (0x50, 0x58));
        assert_eq!((offset_of!(SpotVolume, scaled), offset_of!(SpotVolume, raw)), (0x40, 0x48));
        assert_eq!((size_of::<Record>(), offset_of!(Record, user)), (0x40, 0x18));
        assert_eq!(offset_of!(VolumeMaps<113>, spot), 0x3f0);
        assert_eq!((offset_of!(VolumeMaps<113>, perps), offset_of!(VolumeMaps<479>, perps)), (0x7c0, 0x1330));
    }

    type Fold<const GAP: usize> = fn(Option<&Vec<Record>>, u64, &&VolumeMaps<GAP>) -> u64;

    fn cases<const GAP: usize>(fold: Fold<GAP>) {
        let user = |i| Address([i; 20]);
        let record = |i| Record { before: [0; 3], user: user(i), after: [0; 5] };
        let perp = |scaled, raw| PerpVolume { scaled, raw, ..Default::default() };
        let venue = |rows: Vec<(u8, u64, u64)>| PerpVenue {
            before: [0; 12],
            users: rows.into_iter().map(|(i, a, b)| (user(i), perp(a, b))).collect(),
            after: [0; 141],
        };
        let spot = |scaled| SpotVolume { scaled, raw: u64::MAX, ..Default::default() };
        let maps = VolumeMaps::<GAP> {
            before: [0; 126],
            spot: [(user(1), spot(100)), (user(3), spot(u64::MAX))].into_iter().collect(),
            between: [0; GAP],
            perps: vec![venue(vec![]), venue(vec![(1, 3, 1)]), venue(vec![(2, 5, 0), (1, 7, u64::MAX)])],
        };
        let total = |seed, ids: &[u8]| fold(Some(&ids.iter().map(|i| record(*i)).collect()), seed, &&maps);
        assert_eq!(fold(None, 9, &&maps), 9);
        assert_eq!(total(9, &[]), 9);
        assert_eq!(total(9, &[8]), 9);
        assert_eq!(total(9, &[1]), 119);
        // Records are not deduplicated, and raw carries do not change the total.
        assert_eq!(total(0, &[1, 2, 8, 1]), 225);
        assert_eq!(total(u64::MAX - 5, &[2]), u64::MAX);
        assert_eq!(total(u64::MAX - 4, &[2]), u64::MAX);
        assert_eq!(total(1, &[3, 1]), u64::MAX);
    }

    #[test]
    fn totals_in_both_layouts() {
        cases(users_compact);
        cases(users_extended);
    }
}
