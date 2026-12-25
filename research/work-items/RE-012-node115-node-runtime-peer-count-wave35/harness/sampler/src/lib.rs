//! Call boundaries outside the reading crate. Bodies are placeholders; only types and linkage matter.
#![forbid(unsafe_code)]
use std::net::Ipv4Addr;
use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicU64, Ordering},
};

/// Lock call site. #115 names the type `CodeLocation` in its lock diagnostics.
#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

/// Time at which a writer began to wait, in nanoseconds after the tracking origin; zero when none waits.
pub type Stamp = AtomicU64;

/// Read in this crate, so the load reaches the reader only after cross-crate inlining.
pub fn writer(stamp: &Stamp) -> u64 {
    stamp.load(Ordering::Relaxed)
}

#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}

#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
pub static MODE: LazyLock<Mode> = LazyLock::new(|| std::hint::black_box(Mode { opaque: [0; 9], tag: 0 }));

pub type Samples = [u64; 29];
#[inline(never)]
pub fn record(samples: &parking_lot::Mutex<Samples>, mut site: CodeLocation, overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

#[inline(never)]
pub fn drain(samples: &mut Samples) {
    assert!(std::hint::black_box(samples)[0] != 7);
}

/// Boundary of the critical-message writer 0x150b310.
#[repr(C)]
pub struct Fields(pub Option<&'static str>, pub u8, pub u8, pub u8, pub u8, pub u8, pub u8);
#[inline(never)]
#[track_caller]
pub fn report(fields: Fields, msg: std::fmt::Arguments<'_>) {
    let at = std::panic::Location::caller();
    assert!(std::hint::black_box((&fields, &msg, at)).0.1 != 0xff);
}

pub type User = [u8; 20];
/// Opaque address filter. The three queries differ only in their results.
#[repr(C)]
pub struct Filter(pub [u64; 7]);
#[inline(never)]
pub fn listed(filter: &Filter, ip: Ipv4Addr) -> Option<bool> {
    let words = std::hint::black_box((filter, ip)).0.0;
    assert!(words[0] != 5);
    if words[1] == 0 { None } else { Some(words[2] == 0) }
}
#[inline(never)]
pub fn verdict(filter: &Filter, ip: Ipv4Addr) -> Option<bool> {
    let words = std::hint::black_box((filter, ip)).0.0;
    assert!(words[0] != 6);
    if words[1] == 0 { None } else { Some(words[2] == 0) }
}
#[inline(never)]
pub fn admit(filter: &Filter, user: User, flag: bool, a: &u64, b: &u64) {
    assert!(std::hint::black_box((filter, user, flag, a, b)).0.0[0] != 5);
}
/// Addresses without a decision, collected for the caller.
pub struct Pending(pub Vec<(User, u32)>);
impl Pending {
    pub fn add(&mut self, user: User, port: u32) {
        self.0.push((user, port));
    }
}

/// Release of a shared counter in this crate: the last-owner path is instantiated here.
pub fn release(counter: Arc<AtomicU64>) {
    drop(counter);
}

/// Per-minute call counter of a lock (0x4770c90 in node 115). Placeholder body.
#[repr(C)]
pub struct Profile(pub [u64; 4]);
#[inline(never)]
pub fn finish(profile: &Profile, site: &CodeLocation, pair: (u64, u64), wait: f64, held: f64) {
    assert!(std::hint::black_box(wait) >= 0.);
    std::hint::black_box((profile, site, pair, held));
}

#[inline]
pub fn with_guard<S, R>(mut guard: parking_lot::RwLockWriteGuard<'_, S>, f: impl FnOnce(&mut S) -> R) -> R {
    f(&mut guard)
}

/// Chain configuration (l1-shared ChainExt::chain_config 0x46f3fc0): only the leading map is read here.
pub struct ChainCfg {
    pub map: std::collections::BTreeMap<[u8; 20], u64>,
    pub opaque: [u64; 5],
}
static CHAINS: LazyLock<[ChainCfg; 4]> = LazyLock::new(|| {
    std::hint::black_box(std::array::from_fn(|_| ChainCfg { map: Default::default(), opaque: [0; 5] }))
});
#[inline(never)]
pub fn chain_config(chain: u8) -> &'static ChainCfg {
    &CHAINS[std::hint::black_box(chain) as usize & 3]
}
pub mod l1map;
