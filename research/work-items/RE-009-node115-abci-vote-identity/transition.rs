// Probe only. The two output slots alias in time, not by ownership.
static CONFIG: std::sync::LazyLock<String> = std::sync::LazyLock::new(bridge::init);

#[track_caller]
#[inline(never)]
fn schedule(pending: &mut [u64; 4], height: u64, clock: &[u32; 3]) -> [u32; 3] {
    black_box((pending, height, clock, std::panic::Location::caller()));
    black_box([0; 3])
}

#[track_caller]
#[inline(never)]
fn prune(t: &mut Tracker, cutoff: u64, k: &Members, mode: Option<u64>) -> Vec<u64> {
    black_box((t, cutoff, k, mode, std::panic::Location::caller()));
    black_box(Vec::new())
}

#[cfg_attr(replay, inline(always))]
#[cfg_attr(not(replay), inline(never))]
fn advance(t: &mut Tracker, h: u64, k: &Members, l: &Limits) {
    t.watermark = t.watermark.max(h);
    std::sync::LazyLock::force(&CONFIG);
    schedule(&mut t.pending, h, &l.clock);
    if h == l.height {
        t.sealed = true;
        t.marker = None;
    }
    prune(t, h.saturating_sub(50_000), k, None);
}
