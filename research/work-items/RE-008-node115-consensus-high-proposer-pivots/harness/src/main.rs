//! Static build harness for the two large proposer sorts in Linux node #115.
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
    rows.sort();
}

fn main() {
    rank_fallback(black_box(&mut [(0, [0; 20]); 40]));
    order_events(black_box(&mut [(Time(0.), None); 40]));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: usize) -> Key {
        let mut bytes = [0; 20];
        bytes[19] = (i.wrapping_mul(71) % 251) as u8;
        bytes
    }

    #[test]
    fn fallback_both_columns_descend() {
        for n in [21, 32, 63, 64, 65, 257, 1024] {
            let mut rows: Vec<_> = (0..n).map(|i| ((i % 7) as u64, key(i))).collect();
            let mut expected = rows.clone();
            expected.sort_unstable();
            expected.reverse();
            rank_fallback(&mut rows);
            assert_eq!(rows, expected);
        }
    }

    #[test]
    fn event_total_order_with_tag_and_last_byte_ties() {
        let times = [0., -0., f64::NAN, -f64::NAN, -1., 1., f64::INFINITY];
        for n in [21, 32, 63, 64, 65, 257, 1024] {
            let mut events: Vec<_> = (0..n)
                .map(|i| (Time(times[i % times.len()]), (i % 5 != 0).then(|| key(i))))
                .collect();
            let mut expected = events.clone();
            expected.sort_unstable_by(|(x, a), (y, b)| x.0.total_cmp(&y.0).then_with(|| a.cmp(b)));
            order_events(&mut events);
            assert_eq!(events, expected);
        }
    }
}
