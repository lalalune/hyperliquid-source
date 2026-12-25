//! Step sampler: time since the last step per key, and a daily look at the counts per date. MIT.
use base::{cadence::Cadence, finite, l1_map::L1Map, observer::Observer};
use chrono::{NaiveDate, Timelike, Utc};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum L1Step {
    RecoveredSignerToUser,
    BeginBlock,
    DeliverSignedActions,
    EndBlock,
    Commit,
    RespHashCheck,
}

pub trait Key: Copy + Ord + std::fmt::Debug {
    fn observer(&self, scaled: bool) -> Observer;
}
impl Key for u64 {
    fn observer(&self, scaled: bool) -> Observer {
        let mut o = Observer::new(0, 0.01, &{
            std::fmt::format(format_args!("{}/{}/{}", "seq_task", "begin_block", self))
        });
        if scaled {
            o.scaled = true;
        }
        o.fine = Some(0.01);
        o
    }
}
impl Key for L1Step {
    fn observer(&self, scaled: bool) -> Observer {
        let mut o = Observer::new(0, 0.01, &{
            std::fmt::format(format_args!("{}/{}/{}", "seq_task", "l1", *self as u8))
        });
        if scaled {
            o.scaled = true;
        }
        o.fine = Some(0.02);
        o
    }
}

#[inline(always)]
fn seconds_since(start: Instant) -> f64 {
    finite(start.elapsed().as_secs_f64())
}

pub struct Sampler<K> {
    pub observers: L1Map<K, Observer>,
    pub cadence: Cadence,
}

impl<K: Key> Sampler<K> {
    #[inline(always)]
    fn observer(&mut self, key: K, scaled: bool) -> &mut Observer {
        self.observers.entry(key).or_make(|| key.observer(scaled))
    }

    #[inline(always)]
    fn go(&mut self, key: K, start: &mut Instant) {
        let elapsed = seconds_since(*start);
        *start = Instant::now();
        self.observer(key, false).record(elapsed, 1);
        let now = Utc::now().naive_utc();
        if !self.cadence.tick(&now) {
            return;
        }
        let mut by_date: L1Map<NaiveDate, Vec<(u64, K)>> = L1Map::new();
        for (&key, observer) in self.observers.rows() {
            by_date
                .entry(observer.date)
                .or_default()
                .push((observer.count, key));
        }
        if by_date.len() >= 3 {
            let _dates: Vec<_> = by_date.keys().collect();
        }
        if by_date.len() >= 2 && now.hour() * 60 + now.minute() >= 6 {
            let _dates: Vec<_> = by_date.keys().collect();
        }
        // The compiled u64 function keeps only the walk that frees the rows, so this fold is an assumption.
        for (_, rows) in by_date {
            let mut least: Option<(u64, K)> = None;
            for row in rows {
                let l = least.get_or_insert(row);
                if row < *l {
                    *l = row;
                }
            }
        }
    }
}

#[inline(never)]
pub fn numeric(s: &mut Sampler<u64>, key: u64, start: &mut Instant) {
    s.go(key, start)
}
#[inline(never)]
pub fn l1(s: &mut Sampler<L1Step>, key: L1Step, start: &mut Instant) {
    s.go(key, start)
}
