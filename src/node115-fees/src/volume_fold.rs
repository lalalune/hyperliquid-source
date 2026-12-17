//! #115 user folds at 0x2a8ae60 and 0x2a8b0a0, seeded folds at 0x56195a0
//! and 0x561dba0. These projections retain the two
//! different list offsets. The maps implement only the lookup contract.
use std::collections::HashMap;
use std::sync::LazyLock;

type Address = [u8; 20];

/// The perp lookup borrows a local copy. Four-byte alignment is a build
/// assumption for that temporary, not a wire constraint on addresses.
#[derive(Hash, PartialEq, Eq)]
#[repr(align(4))]
pub struct PerpKey(pub Address);

#[repr(C)]
#[derive(Default)]
pub struct PerpVolume {
    before: [u64; 10],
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
    pub users: HashMap<PerpKey, PerpVolume>,
    after: [u64; 144],
}

impl PerpVenue {
    pub fn new(users: HashMap<PerpKey, PerpVolume>) -> Self {
        Self {
            before: [0; 12],
            users,
            after: [0; 144],
        }
    }
}

#[repr(C)]
pub struct VolumeMaps<const GAP: usize> {
    before: [u64; 126],
    pub spot: HashMap<Address, SpotVolume>,
    between: [u64; GAP],
    pub perps: Vec<PerpVenue>,
}

impl<const GAP: usize> VolumeMaps<GAP> {
    pub fn new(spot: HashMap<Address, SpotVolume>, perps: Vec<PerpVenue>) -> Self {
        Self {
            before: [0; 126],
            spot,
            between: [0; GAP],
            perps,
        }
    }
}

#[inline(never)]
fn spot_user<'a>(
    map: &'a HashMap<Address, SpotVolume>,
    key: &impl std::borrow::Borrow<Address>,
) -> Option<&'a SpotVolume> {
    map.get(key.borrow())
}

#[inline(never)]
fn perp_user<'a>(map: &'a HashMap<PerpKey, PerpVolume>, key: &PerpKey) -> Option<&'a PerpVolume> {
    map.get(key)
}

/// Local diagnostic for the target's returning overflow hook.
#[cold]
#[inline(never)]
#[track_caller]
pub fn report_overflow(kind: u8) {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr(),
        "volume overflow {kind} at {}",
        std::panic::Location::caller()
    );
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

#[inline(always)]
fn fold<const GAP: usize>(
    maps: &VolumeMaps<GAP>,
    user: &Address,
    spot_key: &impl std::borrow::Borrow<Address>,
) -> (u64, u64) {
    let (mut scaled, mut raw) = (0, 0);
    for venue in &maps.perps {
        let row = perp_user(&venue.users, &PerpKey(*user)).unwrap_or(&EMPTY_PERP);
        let (a, b) = (row.scaled, row.raw);
        scaled = add_notional(scaled, a);
        raw = add_notional(raw, b);
    }
    let spot = spot_user(&maps.spot, spot_key).unwrap_or(&EMPTY_SPOT);
    let (a, b) = (spot.scaled, spot.raw);
    (add(scaled, a), add(raw, b))
}

/// Returns (scaled, raw) with the perp data pointer at +0x7c8.
pub fn fold_compact(maps: &VolumeMaps<116>, user: &Address) -> (u64, u64) {
    fold(maps, user, user)
}

/// Returns (scaled, raw) with the perp data pointer at +0x1338.
pub fn fold_extended(maps: &VolumeMaps<482>, user: &Address) -> (u64, u64) {
    fold(maps, user, user)
}

// The seeded paths preserve a second address copy until the spot lookup.
#[repr(align(2))]
struct SpotKey(Address);

impl std::borrow::Borrow<Address> for SpotKey {
    fn borrow(&self) -> &Address {
        &self.0
    }
}

/// The subaccount fold dereferences the captured map reference through two pointers.
pub struct SubaccountFold<'a, const GAP: usize> {
    pub maps: &'a &'a VolumeMaps<GAP>,
}

#[inline(always)]
fn accumulate<const GAP: usize>(view: &SubaccountFold<GAP>, seed: u64, user: &Address) -> u64 {
    let maps = *view.maps;
    let spot_key = SpotKey(*user);
    // Both lane additions can report overflow, including the discarded raw total.
    let (scaled, _) = fold(maps, user, &spot_key);
    add(seed, scaled)
}

/// Add this user’s scaled volume to the running total (perp pointer +0x7c8).
pub fn accumulate_compact(view: &SubaccountFold<116>, seed: u64, user: &Address) -> u64 {
    accumulate(view, seed, user)
}

/// Add this user’s scaled volume to the running total (perp pointer +0x1338).
pub fn accumulate_extended(view: &SubaccountFold<482>, seed: u64, user: &Address) -> u64 {
    accumulate(view, seed, user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(size_of::<PerpVenue>(), 0x510);
        assert_eq!(offset_of!(PerpVenue, users), 0x60);
        assert_eq!(offset_of!(PerpVolume, scaled), 0x50);
        assert_eq!(offset_of!(PerpVolume, raw), 0x58);
        assert_eq!(offset_of!(SpotVolume, scaled), 0x40);
        assert_eq!(offset_of!(SpotVolume, raw), 0x48);
        assert_eq!(offset_of!(VolumeMaps<116>, spot), 0x3f0);
        assert_eq!(offset_of!(VolumeMaps<482>, spot), 0x3f0);
        assert_eq!(offset_of!(VolumeMaps<116>, perps), 0x7c0);
        assert_eq!(offset_of!(VolumeMaps<482>, perps), 0x1330);
    }

    fn check<const GAP: usize>(select: fn(&VolumeMaps<GAP>, &Address) -> (u64, u64)) {
        let user = [8; 20];
        let mut other = user;
        other[19] += 1;
        let mut maps = VolumeMaps::new(HashMap::new(), vec![]);
        assert_eq!(select(&maps, &user), (0, 0));
        maps.spot.insert(
            user,
            SpotVolume {
                scaled: 2,
                raw: 7,
                ..Default::default()
            },
        );
        assert_eq!(select(&maps, &user), (2, 7));
        maps.perps.push(PerpVenue::new(HashMap::new()));
        for (scaled, raw) in [(3, 5), (11, 13)] {
            let row = PerpVolume {
                scaled,
                raw,
                ..Default::default()
            };
            maps.perps
                .push(PerpVenue::new(HashMap::from([(PerpKey(user), row)])));
        }
        assert_eq!(select(&maps, &other), (0, 0));
        assert_eq!(select(&maps, &user), (16, 25));
        maps.perps[1].users.get_mut(&PerpKey(user)).unwrap().scaled = u64::MAX - 12;
        assert_eq!(select(&maps, &user), (u64::MAX, 25));
        maps.perps[1].users.get_mut(&PerpKey(user)).unwrap().scaled = 3;
        maps.perps[1].users.get_mut(&PerpKey(user)).unwrap().raw = u64::MAX - 14;
        assert_eq!(select(&maps, &user), (16, u64::MAX));
        maps.perps[1].users.get_mut(&PerpKey(user)).unwrap().scaled = u64::MAX;
        maps.perps[1].users.get_mut(&PerpKey(user)).unwrap().raw = u64::MAX;
        maps.spot.clear();
        assert_eq!(select(&maps, &user), (u64::MAX, u64::MAX));
    }

    #[test]
    fn missing_rows_and_independent_carries_in_both_layouts() {
        check(fold_compact);
        check(fold_extended);
    }

    fn check_seed<const GAP: usize>(select: fn(&SubaccountFold<GAP>, u64, &Address) -> u64) {
        let user = [12; 20];
        let perp = PerpVolume {
            scaled: 8,
            raw: u64::MAX,
            ..Default::default()
        };
        let spot = SpotVolume {
            scaled: 7,
            raw: 1,
            ..Default::default()
        };
        let venue = PerpVenue::new(HashMap::from([(PerpKey(user), perp)]));
        let maps = VolumeMaps::new(HashMap::from([(user, spot)]), vec![venue]);
        let view = SubaccountFold { maps: &&maps };
        assert_eq!(select(&view, 9, &[0; 20]), 9);
        assert_eq!(select(&view, 9, &user), 24);
        assert_eq!(select(&view, u64::MAX - 15, &user), u64::MAX);
        assert_eq!(select(&view, u64::MAX - 14, &user), u64::MAX);
    }

    #[test]
    fn seeded_paths_ignore_raw_total_but_preserve_its_carry() {
        check_seed(accumulate_compact);
        check_seed(accumulate_extended);
    }
}
