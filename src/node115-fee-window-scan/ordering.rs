//! Ordering portion of the #115 caller, from the first column through
//! the two-coordinate loop. Inputs are already seeded, stable slices.
//! This skips earlier checks and subsequent range checks.
//! Excludes signaling NaNs. Assumes masked FP exceptions and DAZ off. See RE-004-node115-part-fees-03-proof.
#[inline(never)]
fn increases(v: &mut core::slice::Windows<f64>) -> bool {
    v.any(|p| p[1] > p[0])
}
/// True reaches the next guard at 0x36a2a0d. The two loop forms preserve
/// distinct length comparisons in the first five inlined scans.
pub fn ordered(s: &Order) -> bool {
    if s.columns[0].windows(2).any(|p| p[1] > p[0])
        || rise(s.columns[1])
        || rise(s.columns[2])
        || rise(s.columns[3])
        || s.columns[4].windows(2).any(|p| p[1] > p[0])
        || s.columns[5].windows(2).any(|p| p[1] > p[0])
        || fails_strict_order(s.volumes)
        || s.levels.windows(2).any(|p| p[0] >= p[1])
        || increases(&mut s.rates.windows(2))
    {
        return false;
    }
    let mut prev = [0.0; 2];
    for &pair in s.pairs {
        if !(pair[0] > prev[0] && pair[1] > prev[1]) {
            return false;
        }
        prev = pair;
    }
    true
}
/// Columns in traversal order, followed by the unsigned thresholds,
/// floating thresholds, last descending series and unseeded pairs.
pub struct Order<'a> {
    pub columns: [&'a [f64]; 6],
    pub volumes: &'a [u64],
    pub levels: &'a [f64],
    pub rates: &'a [f64],
    pub pairs: &'a [[f64; 2]],
}
#[inline(always)]
fn rise(v: &[f64]) -> bool {
    for p in v.windows(2) {
        if p[1] > p[0] {
            return true;
        }
    }
    false
}
#[inline(always)]
fn fails_strict_order(v: &[u64]) -> bool {
    for p in v.windows(2) {
        if p[0] >= p[1] {
            return true;
        }
    }
    false
}
