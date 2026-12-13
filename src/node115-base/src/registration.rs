//! Process-wide stream names from node #115, base/src/singleton_set.rs.
//! The lock here uses std. The target uses a one-byte lock and separate slow paths.
use chrono::NaiveDateTime;
use std::collections::{BTreeSet, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::sync::Mutex;

static NAMES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

include!("registration/token.rs");

#[inline(always)]
fn names() -> std::sync::MutexGuard<'static, BTreeSet<String>> {
    NAMES.lock().unwrap_or_else(|error| error.into_inner())
}

/// The name producer at 0x1501360 takes a random word before reading the clock.
/// The caller supplies both values here.
#[must_use]
pub fn generated_name(word: u32, now: NaiveDateTime) -> String {
    format!("{now}_{word}").replace(' ', "_")
}

/// 0x1564620 hashes the Debug rendering, including the quotes. The string
/// hash adds its own 0xff terminator after those bytes.
#[must_use]
pub fn name_suffix(name: String) -> u64 {
    let mut hasher = DefaultHasher::new();
    format!("{name:?}").hash(&mut hasher);
    hasher.finish()
}
