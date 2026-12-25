//! Scheduled cancel request of the shared action core, #115 `0x2c2cb40`.
//! It checks the user's traded volume through the volume fold `0x2a8ae60`.
use indexmap::IndexMap;
use node115_base::{l1_map::L1Map, limited_display::LimitedDisplay, time::Sample};
use std::hash::{Hash, Hasher};
use std::sync::LazyLock;
use std::time::Duration;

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
pub struct State {
    before: [u64; 12],
    pub now: Sample,
    middle: [u32; 225],
    pub spot: IndexMap<Address, SpotVolume>,
    between: [u64; 113],
    pub perps: Vec<PerpVenue>,
    after: [u64; 1786],
    pub schedules: L1Map<Address, Schedule>,
}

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

/// Scaled and raw traded volume of a user over all perp venues and the spot map (`0x2a8ae60`).
#[inline(never)]
pub fn volumes(state: &State, user: Address) -> (u64, u64) {
    let mut total = (0, 0);
    for venue in &state.perps {
        let row = venue.users.get(&user).unwrap_or(&EMPTY_PERP);
        let (a, b) = (row.scaled, row.raw);
        total = (add_notional(total.0, a), add_notional(total.1, b));
    }
    let spot = spot_user(&state.spot, &user).unwrap_or(&EMPTY_SPOT);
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

/// The scaled volume of a user; the raw one is not needed here.
fn scaled_volume(state: &State, user: &Address) -> u64 {
    volumes(state, *user).0
}

/// Set, replace or clear the time at which all orders of a user are cancelled (`0x2c2cb40`).
/// The time must be more than five seconds ahead, and at most nine earlier ones may have fired.
pub fn schedule_cancel(state: &mut State, user: &Address, at: Option<u64>) -> Result<(), Failure> {
    let scaled = scaled_volume(state, user);
    if scaled < 100_000_000 {
        return Err(Failure::LowVolume(scaled as f64 / 100.0));
    }
    match at {
        Some(ms) => {
            let at = from_unix_millis(ms).map(Sample).map_err(Failure::Time)?;
            if at <= clock::after(state.now, Duration::from_secs(5)) {
                return Err(Failure::TooSoon);
            }
            let row = state.schedules.entry(*user).or_default();
            if row.fired > 9 {
                return Err(Failure::TooManyTriggers);
            }
            row.deadline = Some(at);
        }
        None => {
            if let Some(row) = state.schedules.get_mut(user) {
                row.deadline = None;
            }
        }
    }
    Ok(())
}

/// A second user of the perp map keeps its hash and find bodies out of line.
/// This is a build condition, not a reconstructed function.
pub fn remove(map: &mut IndexMap<Address, PerpVolume>, user: &Address) -> bool {
    map.swap_remove(user).is_some()
}
