// Control for split.rs: the same body iterating L1Map::iter() directly (no large_next). MIT.
fn split(state: &RiskFree, now: NaiveDateTime) -> (Vec<Row>, Vec<Row>) {
    let mut kept = Vec::new();
    let mut expired = Vec::new();
    let window = state.guard.period.get() as f64 / 1000.0;
    let window = if window.is_finite() { window } else { 0.0 };
    let window = window * 1.1;
    let window = if window.is_finite() { window } else { 0.0 };
    for (a, (r, t)) in state.votes.iter() {
        let row = ((A(*a), *r), *t);
        if Sample(*t) + window > Sample(now) {
            kept.push(row);
        } else {
            expired.push(row);
        }
    }
    (kept, expired)
}
