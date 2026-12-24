// Candidate source for node 115 0x36740c0 (1453 B), spliced into the probe of
// RE-001-node115-median-rate-bucket-run in place of its split stand-in. MIT.
fn split(state: &RiskFree, now: NaiveDateTime) -> (Vec<Row>, Vec<Row>) {
    let mut kept = Vec::new();
    let mut expired = Vec::new();
    let window = state.guard.period.get() as f64 / 1000.0;
    let window = if window.is_finite() { window } else { 0.0 };
    let window = window * 1.1;
    let window = if window.is_finite() { window } else { 0.0 };
    let votes = match &state.votes {
        L1Map::Small(rows) => Votes::Small(rows.iter()),
        L1Map::Large(rows) => Votes::Large(rows.iter()),
    };
    for (a, (r, t)) in votes {
        let row = ((A(*a), *r), *t);
        if Sample(*t) + window > Sample(now) {
            kept.push(row);
        } else {
            expired.push(row);
        }
    }
    (kept, expired)
}

type V = (f64, NaiveDateTime);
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
