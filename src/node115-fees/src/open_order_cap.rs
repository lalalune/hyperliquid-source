//! #115 open-order caps: 0x2a82220 (914 B, count lookup 0x2a8a770 out of line)
//! and 0x5495210 / 0x5495680 (1121 B each, count lookup inlined; state
//! layouts differ only in the perp list +0x7c8 / +0x1338 and the count map
//! +0x968 / +0x14d8). Threshold: 1000 + min(scaled / 500_000_000, 4000),
//! flat 10_000 for the eight predicate addresses. The fold helpers repeat
//! `volume_fold.rs`; the maps implement only the lookup contract.
//! 0x2b91990 (1042 B) reuses the extended state: count row 0x2a8a600, user
//! fold 0x2a8b0a0, perp notional sum (+0x60) and a stamp map at +0x4b68.
//! Field names in `rate_budget` / `Budget` are inferred, not recovered.
use std::collections::{BTreeMap, HashMap, VecDeque};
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
    pub notional: u64,
    after: [u64; 2],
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
    // The target lookup 0x4716be0 lives in another codegen unit, so the caller
    // cannot assume the key stays unread; it copies the key on every iteration.
    std::hint::black_box(key);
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

// The cap keeps a second address copy for the spot lookup (+0x60 in the frame).
#[repr(align(2))]
struct SpotKey(Address);

impl std::borrow::Borrow<Address> for SpotKey {
    fn borrow(&self) -> &Address {
        &self.0
    }
}

#[repr(C)]
#[derive(Default)]
pub struct OpenRow {
    head: u64,
    pub filled: u64,
    before: [u64; 2],
    pub count: u64,
    pub cancelled: u64,
    pub at: Stamp,
    tail: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

/// Lazy default count row, reached through the GOT slot 0x64e71a8 (Once state +0x40).
pub static COUNT_DEFAULT: LazyLock<OpenRow> = LazyLock::new(OpenRow::default);

#[repr(align(4))]
pub struct CountKey(pub Address);

/// Stand-in for the count index map; `get` stands for 0x4ef4480.
pub struct CountMap {
    rows: HashMap<Address, OpenRow>,
}

impl CountMap {
    #[inline(never)]
    fn get(&self, key: &CountKey) -> Option<&OpenRow> {
        std::hint::black_box(key);
        self.rows.get(&key.0)
    }
}

/// The count map sits 50 words after the perp list in both layouts.
#[repr(C)]
pub struct CapState<const GAP: usize> {
    pub maps: VolumeMaps<GAP>,
    mid: [u64; 50],
    pub counts: CountMap,
}

#[repr(C)]
pub struct Agent {
    before: [u8; 0xa0],
    pub restricted: bool,
    mid: [u8; 0x17],
    pub exempt: bool,
    gap: [u8; 0xf],
    pub address: Address,
}

#[repr(C)]
pub struct Order {
    before: [u8; 0x19],
    pub side: u8,
    mid: [u8; 0x17],
    pub reduce_only: bool,
}

pub enum Actor<'a> {
    Direct { address: Address, order: &'a Order },
    Agent(&'a Agent),
    Other(Address),
}

impl Actor<'_> {
    #[inline(always)]
    fn address(&self) -> &Address {
        match self {
            Actor::Agent(a) => &a.address,
            Actor::Direct { address, .. } | Actor::Other(address) => address,
        }
    }
}

pub enum OrderError {
    E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23,
    TooManyOpenOrders,
    E25, E26,
    Message(String),
}

/// The eight flat-cap addresses of predicate 0x421a520, in table order.
pub const FLAT_CAP_USERS: [Address; 8] = [
    hex20("010461c14e146ac35fe42271bdc1134ee31c703a"),
    hex20("31ca8395cf837de08b24da3f660e77761dfb974b"),
    hex20("768484f7e2ebb675c57838366c02ae99ba2a9b08"),
    hex20("c64cc00b46101bd40aa1c3121195e85c0b0918d8"),
    hex20("07bed5c08306e026797e5ea93c293abc5673c2ad"),
    hex20("93e2551d821dda1080a372f0b04b86468320333d"),
    hex20("a15099a30bbf2e68942d6f4c43d70d04faeab0a0"),
    hex20("dfc24b077bc1425ad1dea75bcb6f8158e10df303"),
];

const fn hex20(s: &str) -> Address {
    let b = s.as_bytes();
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    if c >= b'a' { c - b'a' + 10 } else { c - b'0' }
}

/// Predicate 0x421a520, reached through the GOT slot 0x64e5ae8.
#[inline(never)]
pub fn is_privileged(user: &Address) -> bool {
    FLAT_CAP_USERS.contains(user)
}

impl CountMap {
    pub fn new(rows: HashMap<Address, OpenRow>) -> Self {
        Self { rows }
    }
}

impl<const GAP: usize> CapState<GAP> {
    pub fn new(maps: VolumeMaps<GAP>, counts: CountMap) -> Self {
        Self { maps, mid: [0; 50], counts }
    }
}

impl OpenRow {
    pub fn with_count(count: u64) -> Self {
        Self { count, ..Self::default() }
    }
}

/// Shared body. The mutable borrow of the actor keeps rustc MIR jump threading
/// from duplicating the count lookup per actor variant, which the target does
/// not do. The block-scoped key lets its stack slot be reused (+0x30).
#[inline(always)]
fn cap<const GAP: usize>(state: &CapState<GAP>, actor: &mut Actor) -> Result<(), OrderError> {
    let user = *actor.address();
    let count = {
        let key = CountKey(user);
        state.counts.get(&key).unwrap_or(&COUNT_DEFAULT).count
    };
    if count < 1000 || matches!(actor, Actor::Agent(a) if a.exempt) || user == [0xff; 20] {
        return Ok(());
    }
    let blocked = match actor {
        Actor::Other(_) => true,
        Actor::Agent(a) => a.restricted,
        Actor::Direct { order, .. } => order.reduce_only || order.side != 2,
    };
    if blocked { return Err(OrderError::TooManyOpenOrders); }
    let limit = if is_privileged(&user) {
        10_000
    } else {
        let spot_key = SpotKey(user);
        let (scaled, _) = fold(&state.maps, &user, &spot_key);
        1000 + (scaled / 500_000_000).min(4000)
    };
    if count >= limit { return Err(OrderError::TooManyOpenOrders); }
    Ok(())
}

/// Open-order cap 0x5495210 (perp list +0x7c8, count map +0x968).
pub fn cap_compact(state: &CapState<116>, actor: &mut Actor) -> Result<(), OrderError> {
    cap(state, actor)
}

/// Open-order cap 0x5495680 (perp list +0x1338, count map +0x14d8).
pub fn cap_extended(state: &CapState<482>, actor: &mut Actor) -> Result<(), OrderError> {
    cap(state, actor)
}

/// Count lookup 0x2a8a770: the same lookup as in `cap`, kept out of line.
#[inline(never)]
fn open_row<'a, const GAP: usize>(state: &'a CapState<GAP>, user: &Address) -> &'a OpenRow {
    let key = CountKey(*user);
    state.counts.get(&key).unwrap_or(&COUNT_DEFAULT)
}

/// Open-order cap 0x2a82220 (914 B) calling the out-of-line count lookup.
pub fn check_open_order_cap(state: &CapState<116>, actor: &mut Actor) -> Result<(), OrderError> {
    let user = *actor.address();
    let count = open_row(state, &user).count;
    if count < 1000 || matches!(actor, Actor::Agent(a) if a.exempt) || user == [0xff; 20] {
        return Ok(());
    }
    let blocked = match actor {
        Actor::Other(_) => true,
        Actor::Agent(a) => a.restricted,
        Actor::Direct { order, .. } => order.reduce_only || order.side != 2,
    };
    if blocked { return Err(OrderError::TooManyOpenOrders); }
    let limit = if is_privileged(&user) {
        10_000
    } else {
        let spot_key = SpotKey(user);
        let (scaled, _) = fold(&state.maps, &user, &spot_key);
        1000 + (scaled / 500_000_000).min(4000)
    };
    if count >= limit { return Err(OrderError::TooManyOpenOrders); }
    Ok(())
}


#[repr(C)]
#[derive(Default)]
pub struct StampRow {
    before: [u64; 2],
    pub at: Stamp,
    tail: u32,
}

pub static STAMP_DEFAULT: LazyLock<StampRow> = LazyLock::new(StampRow::default);

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Stand-in for the shared sorted-ring search 0x24ca4f0.
#[inline(never)]
fn search(deque: &VecDeque<(Address, StampRow)>, key: &Address) -> Result<usize, usize> {
    deque.binary_search_by(|(k, _)| k.cmp(key))
}

impl L1Map<Address, StampRow> {
    pub fn get(&self, key: &Address) -> Option<&StampRow> {
        match self {
            Self::Small(deque) => match search(deque, key) {
                Ok(idx) => deque.get(idx).map(|(_, v)| v),
                Err(_) => None,
            },
            Self::Large(map) => map.get(key),
        }
    }
}

#[repr(C)]
pub struct BudgetState {
    pub cap: CapState<482>,
    gap: [u64; 1740],
    pub stamps: L1Map<Address, StampRow>,
}

#[repr(C)]
pub struct Budget {
    pub total: u64,
    pub over: u64,
    pub budget: u64,
    pub under: u64,
    pub at: Stamp,
}

/// Stand-in for the user fold 0x2a8b0a0, which this caller reaches across codegen units.
#[inline(never)]
fn fold_extended(maps: &VolumeMaps<482>, user: Address) -> (u64, u64) {
    std::hint::black_box(&user);
    fold(maps, &user, &user)
}

/// Stand-in for the count lookup 0x2a8a600 (the extended instance of `open_row`).
#[inline(never)]
fn open_row_extended<'a>(state: &'a CapState<482>, user: Address) -> &'a OpenRow {
    std::hint::black_box(&user);
    open_row(state, &user)
}

/// 0x2b91990: total = scaled + perp notional (both overflow-checked);
/// over/under = saturating differences of OpenRow +0x08 / +0x28;
/// budget = 10_000 + total / 100; at = max(row.at, stamp row at, default).
pub fn rate_budget(state: &BudgetState, user: &Address) -> Budget {
    let row = open_row_extended(&state.cap, *user);
    let (scaled, _) = fold_extended(&state.cap.maps, *user);
    let mut sub = 0;
    for venue in &state.cap.maps.perps {
        let r = perp_user(&venue.users, &PerpKey(*user)).unwrap_or(&EMPTY_PERP);
        sub = add_notional(sub, r.notional);
    }
    let total = add(scaled, sub);
    let (filled, cancelled) = (row.filled, row.cancelled);
    let budget = 10_000 + total / 100;
    let under = cancelled.saturating_sub(filled);
    let over = filled.saturating_sub(cancelled);
    Budget {
        total,
        over,
        budget,
        under,
        at: std::cmp::max(row.at, state.stamps.get(user).unwrap_or(&STAMP_DEFAULT).at),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(offset_of!(Agent, restricted), 0xa0);
        assert_eq!(offset_of!(Agent, exempt), 0xb8);
        assert_eq!(offset_of!(Agent, address), 0xc8);
        assert_eq!(offset_of!(Order, side), 0x19);
        assert_eq!(offset_of!(Order, reduce_only), 0x31);
        assert_eq!(offset_of!(OpenRow, count), 0x20);
        assert_eq!(size_of::<OpenRow>(), 0x40);
        assert_eq!(size_of::<Actor>(), 0x20);
        assert_eq!(size_of::<Result<(), OrderError>>(), 24);
        assert_eq!(offset_of!(CapState<116>, counts), 0x968);
        assert_eq!(offset_of!(CapState<482>, counts), 0x14d8);
        assert_eq!(offset_of!(CapState<116>, maps) + offset_of!(VolumeMaps<116>, perps), 0x7c0);
        assert_eq!(offset_of!(VolumeMaps<482>, perps), 0x1330);
        assert_eq!(offset_of!(OpenRow, filled), 0x08);
        assert_eq!(offset_of!(OpenRow, cancelled), 0x28);
        assert_eq!(offset_of!(OpenRow, at), 0x30);
        assert_eq!(offset_of!(PerpVolume, notional), 0x60);
        assert_eq!(offset_of!(BudgetState, stamps), 0x4b68);
        assert_eq!(size_of::<Budget>(), 0x30);
    }

    #[test]
    fn flat_cap_users() {
        assert_eq!(FLAT_CAP_USERS[0][..4], [0x01, 0x04, 0x61, 0xc1]);
        assert_eq!(FLAT_CAP_USERS[7][19], 0x03);
        assert!(is_privileged(&FLAT_CAP_USERS[3]));
        assert!(!is_privileged(&[0xff; 20]));
    }

    fn state(user: Address, count: u64, scaled: u64) -> CapState<116> {
        let mut spot = HashMap::new();
        let mut row = SpotVolume::default();
        row.scaled = scaled;
        spot.insert(user, row);
        let mut rows = HashMap::new();
        rows.insert(user, OpenRow::with_count(count));
        CapState::new(VolumeMaps::new(spot, vec![]), CountMap::new(rows))
    }

    #[test]
    fn thresholds() {
        let user = [7; 20];
        let other = Actor::Other(user);
        let mut a = Actor::Other(user);
        assert!(check_open_order_cap(&state(user, 999, 0), &mut a).is_ok());
        assert!(cap_compact(&state(user, 999, 0), &mut a).is_ok());
        assert!(cap_compact(&state(user, 1000, 0), &mut a).is_err());
        let order = Order { before: [0; 0x19], side: 2, mid: [0; 0x17], reduce_only: false };
        let mut d = Actor::Direct { address: user, order: &order };
        assert!(cap_compact(&state(user, 1000, 0), &mut d).is_err());
        assert!(cap_compact(&state(user, 1000, 500_000_000), &mut d).is_ok());
        assert!(check_open_order_cap(&state(user, 5000, u64::MAX), &mut d).is_err());
        assert!(check_open_order_cap(&state(user, 4999, u64::MAX), &mut d).is_ok());
        let mut ff = Actor::Other([0xff; 20]);
        assert!(cap_compact(&state([0xff; 20], 10_000, 0), &mut ff).is_ok());
        let _ = other;
    }
}
