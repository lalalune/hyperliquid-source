//! node/src/group_and_seq_sampler.rs: time since the last step, per sequence key.
use base::{cadence::Cadence, l1_map::L1Map, observer::Observer};
use chrono::{NaiveDate, Timelike};
use std::{fmt::Display, time::Instant};

pub struct GroupAndSeqSampler<K> {
    pub observers: L1Map<K, Observer>,
    pub cadence: Cadence,
}

/// Name of the group in front of the sequence key.
pub trait Group {
    const NAME: &'static str;
}

/// Seconds since `start`, zero when the value is not finite.
#[inline]
fn seconds_since(start: Instant) -> f64 {
    let seconds = start.elapsed().as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

impl<K: Ord + Copy + Display + Group> GroupAndSeqSampler<K> {
    #[inline]
    fn observer(&mut self, key: K, scaled: bool) -> &mut Observer {
        self.observers.entry(key).or_insert_with(|| {
            let prefix = "seq_task";
            let mut observer = Observer::new(
                0,
                &{ std::fmt::format(format_args!("{}/{}/{}", prefix, K::NAME, key)) },
                0.01,
            );
            if scaled {
                observer.scaled = true;
            }
            observer.fine = Some(0.01);
            observer
        })
    }

    /// Groups the day sums by day, once per interval. The results are not used in the node either.
    fn check(&mut self) {
        let now = base::utc::now();
        if !self.cadence.due(&now) {
            return;
        }
        let mut by_day: L1Map<NaiveDate, Vec<(u64, K)>> = L1Map::new();
        for (&key, observer) in self.observers.iter() {
            by_day.entry(observer.day).or_default().push((observer.day_sum, key));
        }
        if by_day.len() >= 3 {
            let _days: Vec<&NaiveDate> = by_day.keys().collect();
        }
        if by_day.len() >= 2 && now.naive_utc().hour() * 60 + now.naive_utc().minute() >= 6 {
            let _days: Vec<&NaiveDate> = by_day.keys().collect();
        }
        for (_day, samples) in by_day {
            let mut first: Option<(u64, K)> = None;
            for row in samples {
                let best = first.get_or_insert(row);
                if row < *best {
                    *best = row;
                }
            }
        }
    }

    pub fn sample(&mut self, key: K, start: &mut Instant) {
        let elapsed = seconds_since(*start);
        *start = Instant::now();
        self.observer(key, false).record(elapsed, 1);
        self.check();
    }

    /// Sum of the day counts of every key.
    pub fn day_total(&self) -> u64 {
        let mut total = 0;
        for (_, observer) in self.observers.iter() {
            total += observer.day_sum;
        }
        total
    }
}

/// Build device: unrelated code that gives this module enough size to stay its own codegen unit.
pub fn weight<const N: u64>(input: &[u64], out: &mut [u64]) -> u64 {
    let mut a = N;
    for (i, value) in input.iter().enumerate() {
        a = a.rotate_left(7) ^ value.wrapping_mul(N | 1);
        if a & 3 == N & 3 {
            out[i % 8] = a;
        } else {
            out[(i + 1) % 8] ^= a;
        }
        match a % 5 {
            0 => a ^= out[0],
            1 => a = a.wrapping_add(out[1]),
            2 => a ^= out[2] >> 3,
            3 => a = a.wrapping_sub(out[3]),
            _ => a = !a,
        }
    }
    a
}
