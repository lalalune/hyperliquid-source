//! #115 open-order cap 0x2a82220 (914 B) with the compact user volume fold
//! inlined. Threshold: 1000 + min(scaled / 500_000_000, 4000), flat 10_000
//! for the eight predicate addresses. The fold helpers repeat
//! `volume_fold.rs`; the maps implement only the lookup contract.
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
pub struct OpenRow {
    before: [u64; 4],
    pub count: u64,
}

/// Stand-in for the open-order count lookup 0x2a8a770 (an index map at
/// state +0x968 with a lazy default row). Only its call contract matters here.
#[inline(never)]
fn open_row<'a>(maps: &'a VolumeMaps<116>, user: &Address) -> &'a OpenRow {
    static EMPTY_ROW: OpenRow = OpenRow { before: [0; 4], count: 0 };
    std::hint::black_box((maps, user));
    std::hint::black_box(&EMPTY_ROW)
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

/// Open-order cap 0x2a82220 (914 B). The mutable borrow of the actor keeps
/// rustc MIR jump threading from duplicating the count lookup per variant,
/// which the target does not do; with a shared borrow the build is 994 B.
pub fn check_open_order_cap(maps: &VolumeMaps<116>, actor: &mut Actor) -> Result<(), OrderError> {
    let user = *actor.address();
    let count = open_row(maps, &user).count;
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
        let (scaled, _) = fold(maps, &user, &spot_key);
        1000 + (scaled / 500_000_000).min(4000)
    };
    if count >= limit { return Err(OrderError::TooManyOpenOrders); }
    Ok(())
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
        assert_eq!(size_of::<Actor>(), 0x20);
        assert_eq!(offset_of!(VolumeMaps<116>, perps), 0x7c0);
    }

    #[test]
    fn result_size() {
        assert_eq!(size_of::<Result<(), OrderError>>(), 24);
    }

    #[test]
    fn flat_cap_users() {
        assert_eq!(FLAT_CAP_USERS[0][..4], [0x01, 0x04, 0x61, 0xc1]);
        assert_eq!(FLAT_CAP_USERS[7][19], 0x03);
        assert!(is_privileged(&FLAT_CAP_USERS[3]));
        assert!(!is_privileged(&[0xff; 20]));
    }

    #[test]
    fn below_floor_passes() {
        let maps = VolumeMaps::new(HashMap::new(), vec![]);
        let mut actor = Actor::Other([1; 20]);
        assert!(check_open_order_cap(&maps, &mut actor).is_ok());
    }
}
