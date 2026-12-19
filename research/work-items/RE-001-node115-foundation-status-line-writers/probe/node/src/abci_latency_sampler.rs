//! The node #115 ABCI latency sampler, here only as a user of the record writer.
use base::{
    metrics::Histogram,
    records::{put, Liner, Writer},
};
use chrono::{NaiveDateTime, TimeDelta, Utc};
use serde::Serialize;

/// The first words of the block argument. The meaning of `key` is not claimed.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Block {
    pub key: [u64; 3],
    pub time: NaiveDateTime,
}

#[derive(Serialize)]
struct Record {
    key: [u64; 3],
    #[serde(serialize_with = "stamp")]
    time: NaiveDateTime,
    #[serde(serialize_with = "stamp")]
    start: NaiveDateTime,
    elapsed: f64,
}

#[repr(C)]
pub struct Sampler {
    pub interval: Histogram,
    pub wait: Histogram,
    pub apply: Histogram,
    pub writer: Writer,
    pub start: Option<NaiveDateTime>,
}

fn stamp<S: serde::Serializer>(time: &NaiveDateTime, to: S) -> Result<S::Ok, S::Error> {
    to.collect_str(&format_args!("{time:?}"))
}

fn seconds(delta: TimeDelta) -> f64 {
    let secs = delta.num_seconds();
    let nanos = delta.subsec_nanos();
    let value = (secs as f64 + nanos as f64 / 1e9).max(0.0);
    if value.is_finite() {
        value
    } else {
        0.0
    }
}

fn since(end: NaiveDateTime, start: NaiveDateTime) -> f64 {
    if end < start {
        0.0
    } else {
        seconds(end - start)
    }
}

impl Sampler {
    #[inline(always)]
    fn sample(&mut self, key: [u64; 3], time: &NaiveDateTime, now: NaiveDateTime, first: bool) {
        let Some(start) = self.start else { return };
        if first {
            self.wait.observe(since(start, *time), 1);
        }
        let elapsed = seconds(now - start);
        self.apply.observe(elapsed.clamp(0.0, 60.0), 1);
        self.writer.write(
            now,
            &Record {
                key,
                elapsed,
                time: *time,
                start,
            },
        );
        self.writer.flush();
    }

    #[inline(never)]
    pub fn finish(&mut self, block: &Block, first: bool) {
        let [a, b, c] = block.key;
        let now = Utc::now().naive_utc();
        self.sample([a, b, c], &block.time, now, first)
    }
}

/// Other users keep the writer and the drop glue out of line. None of these are claimed.
#[inline(never)]
pub fn others(writer: &mut Writer, block: &Block, now: &NaiveDateTime) {
    writer.write(
        *now,
        &Record {
            key: block.key,
            elapsed: 0.5,
            time: *now,
            start: *now,
        },
    );
    if let Some(liner) = &mut writer.liner {
        put(
            liner,
            now,
            &Record {
                key: block.key,
                elapsed: 1.5,
                time: *now,
                start: *now,
            },
        );
    }
    if let Some(liner) = &mut writer.liner {
        let mut record = Record {
            key: block.key,
            elapsed: 2.5,
            time: *now,
            start: *now,
        };
        base::records::renew(liner, &record);
        record.elapsed = 3.5;
        base::records::renew(liner, &record);
    }
    writer.liner = None;
    writer.flush();
}

#[inline(never)]
pub fn more(all: &mut Vec<Writer>, at: usize, file: std::io::BufWriter<std::fs::File>) {
    drop(file);
    all[at].liner.take();
    all.truncate(at);
}

#[inline(never)]
pub fn swap(liners: &mut [Liner]) {
    for (at, liner) in liners.iter_mut().enumerate() {
        base::records::renew(liner, &at);
    }
}
