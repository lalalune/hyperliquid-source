//! Scheduled cancel request with its volume check, #115 `0x5569580` and `0x5569c10`.
//! The two bodies differ only in the state layout selected by `GAP`.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use node115_base::{l1_map::L1Map, limited_display::LimitedDisplay, time::Sample};
use std::hash::{Hash, Hasher};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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

#[derive(Default)]
pub struct Schedule {
    pub fired: u64,
    pub deadline: Option<Sample>,
}

#[repr(C)]
pub struct State<const GAP: usize> {
    before: [u64; 12],
    pub now: Sample,
    middle: [u32; 225],
    pub spot: IndexMap<Address, SpotVolume>,
    between: [u64; GAP],
    pub perps: Vec<PerpVenue>,
    after: [u64; 1786],
    pub schedules: L1Map<Address, Schedule>,
}

/// State with the perp list pointer at +0x7c8.
pub type Compact = State<113>;
/// State with the perp list pointer at +0x1338.
pub type Extended = State<479>;

/// Selected failures. `First` and `Last` stand for the rest of the tag range,
/// which puts the success tag at 0x1a2.
#[repr(u16)]
#[derive(Debug)]
pub enum Failure {
    First = 0,
    Time(anyhow::Error) = 0x89,
    TooSoon = 0x11b,
    TooManyTriggers = 0x11c,
    LowVolume(f64) = 0x11d,
    Last = 0x1a1,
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
fn fold<const GAP: usize>(state: &State<GAP>, spot_key: Address, user: &Address) -> (u64, u64) {
    let mut total = (0, 0);
    for venue in &state.perps {
        // Each lookup takes its own copy of the address.
        let row = venue.users.get(&{ *user }).unwrap_or(&EMPTY_PERP);
        let (a, b) = (row.scaled, row.raw);
        total = (add_notional(total.0, a), add_notional(total.1, b));
    }
    let spot = spot_user(&state.spot, &spot_key).unwrap_or(&EMPTY_SPOT);
    let (a, b) = (spot.scaled, spot.raw);
    (add(total.0, a), add(total.1, b))
}

/// Same operation as `node115_base::time::from_unix_millis`. The target inlines
/// it as if both were in one crate.
fn from_unix_millis(ms: u64) -> anyhow::Result<chrono::NaiveDateTime> {
    let seconds = (ms / 1_000) as i64;
    let nanos = (ms % 1_000) as u32 * 1_000_000;
    match chrono::DateTime::from_timestamp(seconds, nanos) {
        Some(time) => Ok(time.naive_utc()),
        None => invalid_millis(&ms),
    }
}

#[cold]
#[inline(never)]
fn invalid_millis(ms: &u64) -> anyhow::Result<chrono::NaiveDateTime> {
    let message = LimitedDisplay(format_args!("from_unix_millis: out-of-range input {}", *ms));
    Err(anyhow::Error::msg(format!("{message}")))
}

/// Store a deadline more than five seconds ahead, unless ten earlier ones fired.
#[inline(always)]
fn set<const GAP: usize>(state: &mut State<GAP>, user: &Address, at: Sample) -> Result<(), Failure> {
    if at <= state.now + 5.0 {
        return Err(Failure::TooSoon);
    }
    let row = state.schedules.entry(*user).or_default();
    if row.fired > 9 {
        return Err(Failure::TooManyTriggers);
    }
    row.deadline = Some(at);
    Ok(())
}

#[inline(always)]
fn request<const GAP: usize>(state: &mut State<GAP>, user: &Address, at: Option<u64>) -> Result<(), Failure> {
    // The raw total is discarded, but its carry is still reported.
    let (scaled, _) = fold(state, *user, user);
    if scaled < 100_000_000 {
        return Err(Failure::LowVolume(scaled as f64 / 100.0));
    }
    let Some(ms) = at else {
        if let Some(row) = state.schedules.get_mut(user) {
            row.deadline = None;
        }
        return Ok(());
    };
    let at = from_unix_millis(ms).map(Sample).map_err(Failure::Time)?;
    set(state, user, at)
}

pub fn request_compact(state: &mut Compact, user: &Address, at: Option<u64>) -> Result<(), Failure> {
    request(state, user, at)
}

pub fn request_extended(state: &mut Extended, user: &Address, at: Option<u64>) -> Result<(), Failure> {
    request(state, user, at)
}

/// A second user of the perp map keeps its hash and find bodies out of line.
/// This is a build condition, not a reconstructed function.
pub fn remove(map: &mut IndexMap<Address, PerpVolume>, user: &Address) -> bool {
    map.swap_remove(user).is_some()
}

#[cfg(test)]
mod tests;
