// Candidate sources spliced into the probe of RE-001-node115-median-rate-bucket-run (splice.py). MIT.
// split: node 115 0x36740c0 (median_risk_free_rate vote split), near miss.
// split10: node 115 0x3673b80 (median_reference_oracle_px vote split, constant 10 s window).
// Votes / large_next: build device, the BTreeMap branch calls a never-inlined wrapper that stands for
// the call to btree_map::Iter::next at 0x37c3960.
fn split(state: &RiskFree, now: NaiveDateTime) -> (Vec<VoteRow>, Vec<VoteRow>) {
    let mut expired = Vec::new();
    let mut kept = Vec::new();
    let window = state.guard.period.get() as f64 / 1000.0;
    let window = if window.is_finite() { window } else { 0.0 };
    let window = window * 1.1;
    let window = if window.is_finite() { window } else { 0.0 };
    let votes = match &state.votes {
        L1Map::Small(rows) => Votes::Small(rows.iter()),
        L1Map::Large(rows) => Votes::Large(rows.iter()),
    };
    for (a, v) in votes {
        let (a, v) = (*a, *v);
        if Sample(v.1) + window > Sample(now) {
            kept.push((a, v));
        } else {
            expired.push((a, v));
        }
    }
    (kept, expired)
}

type V = (f64, NaiveDateTime);
/// A vote row: (address, (rate, time)), 48 bytes.
pub type VoteRow = ([u8; 20], V);
enum Votes<'a> {
    Small(std::collections::vec_deque::Iter<'a, ([u8; 20], V)>),
    Large(std::collections::btree_map::Iter<'a, [u8; 20], V>),
}
#[inline(never)]
fn large_next<'a>(rows: &mut std::collections::btree_map::Iter<'a, [u8; 20], V>) -> Option<(&'a [u8; 20], &'a V)> {
    rows.next()
}
impl<'a> Iterator for Votes<'a> {
    type Item = (&'a [u8; 20], &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(rows) => large_next(rows),
        }
    }
}

#[inline(never)]
pub fn split10(votes: &L1Map<[u8; 20], V>, now: NaiveDateTime) -> (Vec<VoteRow>, Vec<VoteRow>) {
    let mut expired = Vec::new();
    let mut kept = Vec::new();
    let votes = match votes {
        L1Map::Small(rows) => Votes::Small(rows.iter()),
        L1Map::Large(rows) => Votes::Large(rows.iter()),
    };
    for (a, v) in votes {
        let (a, v) = (*a, *v);
        if Sample(v.1) + 10.0 > Sample(now) {
            kept.push((a, v));
        } else {
            expired.push((a, v));
        }
    }
    (kept, expired)
}
