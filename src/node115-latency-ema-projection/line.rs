//! Projected-row line writer. Effects and optional token overrides are supplied
//! by the caller. No system clock, file or global process state is accessed here.
use crate::{DenominatorNotPositive, Key, Row, Trackers};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};

/// Packed date, seconds within the day, and fractional nanoseconds.
pub type Stamp = [u32; 3];

/// The date and two bytes returned alongside a replacement path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Period {
    pub date: u32,
    pub hourly: u8,
    pub hour: u8,
}

pub enum Rows {
    Small(VecDeque<Row>),
    Large(BTreeMap<Key, f64>),
}

impl Trackers {
    /// Set iteration and filtering already give unique, ascending keys.
    /// The storage threshold counts hits after projection.
    pub fn build_rows(&self, keys: &BTreeSet<Key>) -> Result<Rows, DenominatorNotPositive> {
        Ok(Rows::from_projected(self.collect_keys(keys)?))
    }
}

impl Rows {
    /// Stable key ordering preserves the last projected value for each key.
    /// The producer's set input is unique. This stage also models the
    /// helper on unsorted batches independently of the upstream iterator.
    #[inline]
    pub fn from_projected(mut rows: Vec<Row>) -> Self {
        rows.sort_by_key(|row| row.key);
        crate::compact_adjacent(&mut rows);
        if rows.len() <= 64 {
            let mut deque = VecDeque::from(rows);
            deque.shrink_to_fit();
            Rows::Small(deque)
        } else {
            Rows::Large(rows.into_iter().map(|row| (row.key, row.value)).collect())
        }
    }
}

/// The time helper appends a quoted JSON token. None models a returned
/// serialization error. Finite values receive the exact bits from the row.
pub trait Tokens {
    #[cfg(feature = "json")]
    fn time(&mut self, [date, seconds, nanos]: Stamp, out: &mut Vec<u8>) -> Option<()> {
        let text = node115_checkpoint_clock_text::render_checkpoint_clock(date, seconds, nanos)?;
        out.push(b'"');
        out.extend_from_slice(text.as_str().as_bytes());
        out.push(b'"');
        Some(())
    }

    #[cfg(feature = "json")]
    fn finite(&mut self, value: f64, out: &mut Vec<u8>) {
        crate::number::append(&value, &mut crate::number::Sink(out));
    }

    #[cfg(not(feature = "json"))]
    fn time(&mut self, stamp: Stamp, out: &mut Vec<u8>) -> Option<()>;
    #[cfg(not(feature = "json"))]
    fn finite(&mut self, value: f64, out: &mut Vec<u8>);
}

impl Rows {
    /// Render a normal collector line. Invalid logical clocks return None.
    #[cfg(feature = "json")]
    pub fn json_line(&self, stamp: Stamp) -> Option<Vec<u8>> {
        struct Json;
        impl Tokens for Json {}
        self.line(stamp, &mut Json)
    }

    pub fn line(&self, stamp: Stamp, tokens: &mut impl Tokens) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(128);
        out.push(b'[');
        tokens.time(stamp, &mut out)?;
        out.extend_from_slice(b",[");
        let mut first = true;
        let mut pair = |key: &Key, value: f64| {
            if !first {
                out.push(b',');
            }
            first = false;
            out.extend_from_slice(b"[\"0x");
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for &byte in key {
                out.push(HEX[(byte >> 4) as usize]);
                out.push(HEX[(byte & 15) as usize]);
            }
            out.extend_from_slice(b"\",");
            if value.is_finite() {
                tokens.finite(value, &mut out);
            } else {
                out.extend_from_slice(b"null");
            }
            out.push(b']');
        };
        match self {
            Self::Small(q) => q.iter().for_each(|r| pair(&r.key, r.value)),
            Self::Large(map) => map.iter().for_each(|(k, &v)| pair(k, v)),
        }
        out.extend_from_slice(b"]]\n");
        Some(out)
    }
}

/// Logical writer state. None corresponds to the disabled writer sentinel.
pub struct Writer<W> {
    pub handle: Option<W>,
    pub period: Period,
    pub last: Stamp,
    pub flush: bool,
}

/// Boundaries of the rotation, file and clock helpers on normal returns.
pub trait Effects<W>: Tokens {
    type Path;
    fn now(&mut self) -> Stamp;
    fn rotate(&mut self, current: Period, stamp: Stamp) -> Option<(Period, Self::Path)>;
    fn open(&mut self, path: Self::Path) -> Option<W>;
    fn write(&mut self, handle: &mut Option<W>, stamp: Stamp, line: &[u8]);
    fn flush_enabled(&mut self) -> bool;
    fn flush(&mut self, handle: &mut W);
}

impl<W> Writer<W> {
    /// Rows are consumed even if disabled. A returned serialization error
    /// skips the byte write but still advances the stamp and checks flush.
    pub fn consume(&mut self, rows: Rows, io: &mut impl Effects<W>) -> Stamp {
        let stamp = io.now();
        let next = io.rotate(self.period, stamp);
        if self.handle.is_none() {
            return stamp;
        }
        if let Some((period, path)) = next {
            self.handle = io.open(path);
            self.period = period;
        }
        if let Some(line) = rows.line(stamp, io) {
            io.write(&mut self.handle, stamp, &line);
        }
        self.last = stamp;
        if self.flush && io.flush_enabled() {
            if let Some(handle) = self.handle.as_mut() {
                io.flush(handle);
            }
        }
        stamp
    }
}
