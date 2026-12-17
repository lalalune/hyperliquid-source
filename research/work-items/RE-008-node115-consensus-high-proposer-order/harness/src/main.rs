//! Static build harness for the two short proposer sorts in Linux node #115.
#![forbid(unsafe_code)]
use std::cmp::{Ordering, Reverse};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Key = [u8; 20];
type Fallback = (u64, Key);
type Event = (Time, Option<Key>);

#[derive(Clone, Copy, Debug)]
struct Time(f64);

impl Time {
    // Order binary64 encodings, including signed zeros and NaN payloads.
    fn ordered_bits(self) -> u64 {
        let bits = self.0.to_bits();
        if bits >> 63 != 0 {
            !bits
        } else {
            bits | 1 << 63
        }
    }
}

impl PartialEq for Time {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}
impl Eq for Time {}
impl PartialOrd for Time {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Time {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ordered_bits().cmp(&other.ordered_bits())
    }
}

#[inline(never)]
fn rank_fallback(rows: &mut [Fallback]) {
    rows.sort_by_key(|row| Reverse(*row));
}

#[inline(never)]
fn order_events(rows: &mut [Event]) {
    rows.sort_by(|left, right| left.cmp(right));
}

fn main() {
    rank_fallback(black_box(&mut [(0, [0; 20]); 20]));
    order_events(black_box(&mut [(Time(0.), None); 20]));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_descends_through_last_key_byte() {
        let low = [0; 20];
        let mut high = low;
        high[19] = 0xff;
        let mut rows = [(0, low), (u64::MAX, low), (0, high), (0, high)];
        rank_fallback(&mut rows);
        assert_eq!(rows, [(u64::MAX, low), (0, high), (0, high), (0, low)]);
    }

    #[test]
    fn event_ties_and_binary64_boundaries() {
        let low = [0; 20];
        let mut high = low;
        high[19] = 0xff;
        let mut rows = [
            (Time(f64::from_bits(0x7ff8_0000_0000_0001)), None),
            (Time(0.), Some(high)),
            (Time(-0.), Some(high)),
            (Time(0.), Some(low)),
            (Time(0.), None),
            (Time(f64::NEG_INFINITY), None),
            (Time(f64::from_bits(0xfff8_0000_0000_0001)), None),
            (Time(f64::INFINITY), None),
        ];
        let original = rows;
        order_events(&mut rows);
        assert_eq!(rows, [6, 5, 2, 4, 3, 1, 7, 0].map(|i| original[i]));
    }

    #[test]
    fn short_sort_cutoff_and_empty_slices() {
        for len in [0, 1, 2, 19, 20, 21] {
            let mut rows: Vec<_> = (0..len).map(|i| (i, [0; 20])).collect();
            rank_fallback(&mut rows);
            assert!(rows.iter().map(|r| r.0).eq((0..len).rev()));
            let mut events: Vec<_> = rows.iter().map(|r| (Time(r.0 as f64), None)).collect();
            order_events(&mut events);
            assert!(events.iter().map(|(time, _)| time.0 as u64).eq(0..len));
        }
    }
}
