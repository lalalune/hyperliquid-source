//! Event recorder. Node #115 0x4524e40 (369 B, GOT slot
//! 0x64e4ea8, 1047 call sites). Arithmetic callers pass a kind byte and their
//! Location after an overflowing add or sub and continue with a saturated value.
//! The recorder keeps the latest call site per kind under the global
//! parking_lot RwLock at 0x64fdb00 (LazyLock once word 0x64fdb28).

use crate::adaptive_map::AdaptiveMap;
use parking_lot::RwLock;
use std::panic::Location;
use std::sync::LazyLock;

/// A call site without its column: the target copies 20 bytes (file, line).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Site {
    pub file: &'static str,
    pub line: u32,
}

/// Event kind: a fieldless enum with exactly 12 variants. Node #115 0x3888780
/// stores 13 (variant count + 1) as the niche of a nested Option over
/// (Kind, Site). Callers pass 0, 10 and 11; the original names are unknown.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Kind {
    K0,
    K1,
    K2,
    K3,
    K4,
    K5,
    K6,
    K7,
    K8,
    K9,
    K10,
    K11,
}

static EVENTS: LazyLock<RwLock<AdaptiveMap<Kind, Site>>> =
    LazyLock::new(|| RwLock::new(AdaptiveMap::new()));

/// Records kind at the caller's location (node #115 0x4524e40).
#[track_caller]
pub fn overflow_event(kind: Kind) {
    let loc = Location::caller();
    EVENTS.write().insert(kind, Site { file: loc.file(), line: loc.line() });
}

/// Forgets every recorded call site (node #115 0x4524c20, GOT slot 0x64e6b50).
pub fn reset() {
    let mut events = EVENTS.write();
    *events = AdaptiveMap::new();
}

/// Latest recorded call site for kind.
pub fn last_site(kind: Kind) -> Option<Site> {
    EVENTS.read().get(&kind).copied()
}

// Reconstructed callers can retain the original Location even in a new source tree.
#[inline]
pub(crate) fn record_at(kind: Kind, site: Site) {
    EVENTS.write().insert(kind, site);
}
