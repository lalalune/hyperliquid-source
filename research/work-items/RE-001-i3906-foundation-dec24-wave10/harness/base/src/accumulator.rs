//! Counts and signed sums written at most every 30 s.
use crate::daily_liner::{DailyLiner, Line};
use crate::time::{now, Cadence, Sample};
use std::io::Write;

#[derive(Default)]
struct Totals { n: u64, delta: i64 }
struct TimeNDelta { time: Sample, n: u64, delta: i64 }
impl Line for TimeNDelta {
    #[inline(never)]
    fn encode(&self, out: &mut Vec<u8>) -> std::io::Result<()> {
        write!(out, "{{\"time\":\"{:?}\",\"n\":{},\"delta\":{}}}", self.time.0, self.n, self.delta)
    }
}
pub struct Accumulator { name: String, stream: DailyLiner, totals: Totals, gate: Cadence }
#[inline]
fn add(a: i64, b: i64) -> i64 {
    let (s, over) = a.overflowing_add(b);
    if over { a.saturating_add(b) } else { s }
}
impl Accumulator {
    #[inline(never)]
    pub fn new(name: &str) -> Self {
        Accumulator { name: name.to_string(), stream: DailyLiner::open(format!("accumulator_buckets/{name}")).into_hourly(&now()), totals: Totals::default(), gate: Cadence { interval: 30.0, last: None } }
    }
    pub fn name(&self) -> &str { &self.name }
    #[inline(never)]
    pub fn add(&mut self, delta: i64) {
        let now = now();
        self.totals = Totals { delta: add(self.totals.delta, delta), n: self.totals.n.saturating_add(1) };
        if self.gate.tick(now) {
            self.stream.write(&now, &TimeNDelta { time: now, n: self.totals.n, delta: self.totals.delta });
            self.totals = Totals::default();
        }
    }
}
