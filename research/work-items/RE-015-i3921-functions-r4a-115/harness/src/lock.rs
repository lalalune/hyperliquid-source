//! Read path of the profiled reader-writer lock. Opaque spans have no inferred contents.
use parking_lot::{RwLock, RwLockReadGuard};
pub use sampler::CodeLocation as Site;
use std::{hint::black_box, num::NonZeroUsize, sync::LazyLock, time::Instant};

#[repr(C)]
pub struct Tracking {
    pub(crate) samples: [u64; 30],
    pub(crate) writer: sampler::Stamp,
    pub(crate) origin: Instant,
}

#[repr(C)]
pub struct Lock<S> {
    pub(crate) prefix: [u64; 5],
    pub(crate) tracking: Option<Tracking>,
    pub(crate) rest: [u64; 174],
    pub(crate) sample: bool,
    pub(crate) inner: RwLock<S>,
    pub(crate) enabled: bool,
}

/// Offsets read from the node, for the 0x470-byte state.
const _: () = {
    use {crate::model::State, std::mem::offset_of};
    assert!(offset_of!(Lock<State>, tracking) == 0x28 && offset_of!(Tracking, writer) == 0xf0);
    assert!(offset_of!(Tracking, origin) == 0xf8 && offset_of!(Lock<State>, sample) == 0x6a0);
    assert!(offset_of!(Lock<State>, inner) == 0x6a8 && offset_of!(Lock<State>, enabled) == 0xb20);
};

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

#[inline(always)]
fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}

/// Part of a tracked read that overlapped a waiting writer.
#[inline(always)]
pub(crate) fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = sampler::writer(&t.writer);
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}

/// One timed read. As a struct its layout follows alignment, so a 16-byte aligned value precedes both times.
struct Timed<R> {
    wait: f64,
    held: f64,
    value: R,
}

/// Times an acquisition and the work under it. The acquisition is an argument of its own, declared before the work.
#[inline(always)]
fn measure<G, R>(acquire: impl FnOnce() -> G, work: impl FnOnce(G) -> R) -> Timed<R> {
    let start = Instant::now();
    let guard = acquire();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let value = work(guard);
    let held = elapsed(acquired, Instant::now());
    Timed { wait, held, value }
}

impl<S> Lock<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    /// Reads under the lock, inside the outer lock scope. The tracked path also measures the overlap with a waiting
    /// writer. The slot of the site copy is live before the reader closure is stored; the copy itself follows.
    #[inline(always)]
    pub fn compute_read<T>(&self, id: &Id, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            let tracked = move |guard: RwLockReadGuard<'_, S>| {
                let Some(t) = &self.tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            };
            place = *site;
            self.timed(&self.tracking, tracked, &place)
        })
    }

    /// `tracking` arrives as an argument, so its address is taken before the measurement starts.
    #[inline(always)]
    fn timed<'g, T>(
        &'g self,
        tracking: &Option<Tracking>,
        read: impl FnOnce(RwLockReadGuard<'g, S>) -> (T, Option<f64>),
        site: &Site,
    ) -> T {
        let allow = self.enabled;
        let Timed { wait, held, value: (value, blocked) } =
            self.finish_sample(allow, measure(|| self.inner.read(), read));
        if let Some(t) = tracking
            && let Some(o) = blocked
        {
            sampler::record(&t.samples, *site, o);
        }
        if wait + held > 3.0 && sampler::enabled() {
            LazyLock::force(&crate::model::REPORT);
        }
        value
    }
}

pub type Id = (u64, bool);

/// Outer lock scope. Its two call sites keep the closure body out of line.
#[inline(never)]
pub fn scope<R>(id: &Id, run: impl FnOnce() -> R) -> R {
    if !id.1 {
        return run();
    }
    let held = black_box(id.0);
    let r = run();
    black_box(held);
    r
}

/// Another owner of a reply part in the codegen unit of the reads. The node has further callers of two of these drops
/// (0x29f4cd0 from 0x2a40320, 0x29ef6b0 from 0x29ee570); a drop with one caller would be folded into it.
#[inline(never)]
pub fn hold<T>(part: T) {
    black_box(&part);
}

use crate::model::{ActionError, Annotation, Chain, DexLimits, PerpDex, Reply};
/// The name before the first colon is made inside the argument list: the slot of the lookup result is then live while the
/// colon is searched, so the searcher keeps a slot of its own.
fn perp_asset(dexes: &sampler::Dexes, coin: &str) -> Result<u64, ActionError> {
    let dex = dexes.get_by_name(match coin.split_once(':') {
        Some((d, _)) => d,
        None => "",
    })?;
    sampler::parse_perp(coin, dex)
}
#[inline(never)]
pub(crate) fn annotation(coin: String, chain: &Chain) -> Reply<Option<Annotation>> {
    let coin = std::convert::identity(coin);
    if !(coin.len() <= 100) {
        return Err(sampler::coin_too_long(coin));
    }
    let asset = perp_asset(&chain.dexes, &coin)?;
    let row = chain.annotations.get((asset / 10000) as usize).ok_or(ActionError::NoAnnotationStore).unwrap();
    Ok(row.by_asset.get(&asset).map(|s| s.annotation.clone()))
}
#[inline(never)]
/// Further users of the char searcher in this unit keep CharSearcher::next_match out of line, as in the node (0x43cd290).
pub fn other_colon_searches(a: &str, b: &str, c: &str) -> usize {
    a.find(':').unwrap_or(1) + b.find(':').unwrap_or(2) + c.find(':').unwrap_or(3)
}

/// The limits of one DEX. A helper that is inlined by the code generator, not by the MIR inliner: it writes the reply
/// slot of its caller, which decides the lane order of the two amounts.
#[inline(always)]
fn limits(dex: &PerpDex) -> Option<DexLimits> {
    dex.limits.as_ref().map(|l| DexLimits {
        coin_to_oi_cap: l.caps.map.iter().map(|(a, c)| (dex.coin(*a), *c)).collect(),
        max_transfer_ntl: l.max_transfer_ntl as f64 / 1e6,
        oi_sz_cap_per_perp: l.oi_sz_cap_per_perp as f64,
        total_oi_cap: l.total_oi_cap as f64 / 1e6,
    })
}
#[inline(never)]
pub(crate) fn dex_limits(query: String, chain: &Chain) -> Reply<Option<DexLimits>> {
    let query = std::convert::identity(query);
    let found = chain.dexes.perp_dex(&query);
    let dex = match found {
        Ok(d) => d,
        Err(e) => return Err(e),
    };
    Ok(limits(dex))
}
