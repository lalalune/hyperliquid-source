//! Timed count and signed change records at 0x1545900 and 0x1545d20.
use crate::{cadence::FlushGate, daily_liner::DailyLiner, time};
use chrono::NaiveDateTime;
use std::io::Write;

#[derive(Default)]
#[repr(C)]
struct Totals {
    n: u64,
    delta: i64,
}

impl Totals {
    fn add(&mut self, delta: i64) {
        self.delta = self.delta.saturating_add(delta);
        self.n = self.n.saturating_add(1);
    }

    // 0x1545eb0 emits these three fields in order. The date and time
    // formatter at 0x15608d0 separates them with an uppercase T.
    fn encode(&self, out: &mut Vec<u8>, now: NaiveDateTime) -> std::io::Result<()> {
        write!(
            out,
            r#"{{"time":"{now:?}","n":{},"delta":{}}}"#,
            self.n, self.delta
        )
    }
}

/// One independently timed hourly stream. Only observations trigger output.
pub struct Accumulator {
    name: String,
    totals: Totals,
    stream: DailyLiner,
    gate: FlushGate,
}

impl Accumulator {
    /// Create the daily stream, then switch it to hourly mode. The supplied
    /// clock provides the opening times and the draw is used on a name collision.
    #[must_use]
    pub fn open(
        home: &str,
        name: &str,
        mut clock: impl FnMut() -> NaiveDateTime,
        draw: impl FnOnce() -> u32,
    ) -> Self {
        Self::with_stream(name, |path| {
            DailyLiner::open(home, path, &mut clock, draw).into_hourly(&clock())
        })
    }

    pub(crate) fn with_stream(name: &str, hourly: impl FnOnce(&str) -> DailyLiner) -> Self {
        Self {
            name: name.to_owned(),
            totals: Totals::default(),
            stream: hourly(&format!("accumulator_buckets/{name}")),
            gate: FlushGate::with_interval(30.0).unwrap(),
        }
    }

    /// Original name before adding the bucket directory and any collision suffix.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Record a change using the UTC wall clock.
    pub fn record(&mut self, delta: i64) {
        self.record_at(delta, time::utc_now());
    }

    /// Include the current sample before testing the deadline. The first
    /// sample emits immediately. A normal return from the write attempt
    /// clears both totals even if the stream discarded an I/O error.
    pub fn record_at(&mut self, delta: i64, now: NaiveDateTime) {
        self.totals.add(delta);
        if self.gate.tick(&now) {
            self.stream
                .write_line(&now, |out| self.totals.encode(out, now));
            self.totals = Totals::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulator_layout_matches_the_hourly_writer_and_the_entry_stride() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Accumulator>(), 240);
        assert_eq!(offset_of!(Accumulator, name), 0);
        assert_eq!(offset_of!(Accumulator, stream), 24);
        assert_eq!(offset_of!(Accumulator, totals), 200);
        assert_eq!(offset_of!(Accumulator, gate), 216);
    }

    #[test]
    fn both_counters_saturate_and_the_signed_sum_can_move_back() {
        let mut totals = Totals {
            n: u64::MAX - 1,
            delta: i64::MAX,
        };
        totals.add(1);
        assert_eq!((totals.n, totals.delta), (u64::MAX, i64::MAX));
        totals.add(i64::MIN);
        assert_eq!((totals.n, totals.delta), (u64::MAX, -1));
        totals.add(i64::MIN);
        assert_eq!(totals.delta, i64::MIN);
        let mut out = Vec::new();
        totals.encode(&mut out, NaiveDateTime::default()).unwrap();
        assert_eq!(out, br#"{"time":"1970-01-01T00:00:00","n":18446744073709551615,"delta":-9223372036854775808}"#);
    }
}
