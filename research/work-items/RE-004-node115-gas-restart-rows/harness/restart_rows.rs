//! 0x3d72dd0: restart the gas auctions and collect one row for each restart.
#[cfg(not(test))]
mod jem;

use callee::{Auction, SpotMeta, Timestamp};
use std::hint::black_box;

#[repr(C)]
pub struct Row(pub usize, pub Option<[u8; 4]>, pub Option<f64>);

#[repr(C)]
pub struct Bucket {
    name: &'static str,
    low: f64,
    high: f64,
    on: bool,
}

#[inline(never)]
fn report(bucket: &Bucket, text: String) {
    black_box((bucket, text));
}

macro_rules! reports {
    ($bucket:ident: $($part:literal)*) => { $(if black_box($bucket.on) {
        report(&$bucket, format!("{} {} {} {} {}", $part, $bucket.name, $bucket.low, $bucket.high, $bucket.on));
    })* };
}

/// Runs `work` when the bucket is on. The node's function `0x422cff0` also measures the time; the
/// reports here only make the stand-in large enough to stay out of line.
fn timed<F: FnOnce()>(bucket: Bucket, work: F) -> bool {
    reports!(bucket: 1 2 3 4 5 6 7 8);
    if bucket.on {
        work();
    }
    reports!(bucket: 9 10 11 12 13 14 15 16);
    bucket.on
}

pub trait Restart {
    fn restart(&mut self, on: bool) -> bool;
}

impl Restart for Auction {
    #[inline]
    fn restart(&mut self, on: bool) -> bool {
        let Auction { start, amount, multiplier, default, .. } = self;
        timed(Bucket { name: "gas_auction_restart", low: 0.01, high: 0.05, on }, || {
            *start = match amount.take() {
                Some(last) => last.checked_mul(*multiplier).unwrap_or(*start),
                None => *default,
            }
        })
    }
}

#[inline(always)]
fn rows<'a>(auctions: &'a mut [Auction], meta: &'a SpotMeta, now: &'a Timestamp) -> impl Iterator<Item = Row> + 'a {
    auctions.iter_mut().enumerate().filter_map(move |(i, auction)| {
        let units = auction.units(meta);
        let on = auction.new_period(*now);
        if !auction.restart(on) {
            return None;
        }
        auction.previous = auction.pending.take();
        Some(Row(i, auction.previous, units))
    })
}

#[inline(never)]
pub fn restart_rows(auctions: &mut [Auction], meta: &SpotMeta, now: &Timestamp) -> Vec<Row> {
    rows(auctions, meta, now).collect()
}

/// A second user of the collector. The node has three callers.
#[inline(never)]
pub fn restart_count(auctions: &mut [Auction], meta: &SpotMeta, now: &Timestamp) -> usize {
    black_box(rows(auctions, meta, now).collect::<Vec<_>>()).len()
}

/// Other users of `restart`, so that `timed` has more than one caller.
#[inline(never)]
pub fn restart_one(auction: &mut Auction) -> bool {
    black_box(auction.restart(true))
}

#[inline(never)]
pub fn restart_other(auction: &mut Auction) -> bool {
    !black_box(auction.restart(true))
}

pub fn keep() -> usize {
    [restart_rows as *const () as usize, restart_count as *const () as usize, restart_one as *const () as usize, restart_other as *const () as usize]
        .into_iter()
        .fold(0, |all, f| all ^ black_box(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use callee::Token;

    /// 1970-01-01 and `millis`: year 1970, ordinal 1.
    fn at(millis: u32) -> Timestamp {
        Timestamp { date: 1970 << 13 | 1 << 4, seconds: millis / 1000, nanos: millis % 1000 * 1_000_000 }
    }

    fn auction(amount: Option<u64>, last: u64, pending: Option<[u8; 4]>) -> Auction {
        Auction { amount, period: 1000.try_into().unwrap(), last, multiplier: 2, start: 7, token: 1, default: 500, pending, previous: None }
    }

    fn meta() -> SpotMeta {
        SpotMeta::new(vec![Token::new(0), Token::new(2)])
    }

    #[test]
    fn time_is_in_milliseconds() {
        assert_eq!(at(61_234).millis(), 61_234);
        assert_eq!(Timestamp { date: 1969 << 13 | 365 << 4, seconds: 86_399, nanos: 999_000_000 }.millis(), -1);
        assert_eq!(Timestamp { date: 2024 << 13 | 61 << 4, seconds: 0, nanos: 0 }.unix_seconds(), 1_709_251_200);
    }

    #[test]
    fn a_new_period_restarts() {
        let mut all = [auction(Some(300), 1, Some(*b"next")), auction(Some(300), 2, None), auction(None, 0, None)];
        let rows = restart_rows(&mut all, &meta(), &at(2999));
        assert_eq!(rows.iter().map(|r| (r.0, r.1, r.2)).collect::<Vec<_>>(), [(0, Some(*b"next"), Some(3.0)), (2, None, None)]);
        assert_eq!(all.each_ref().map(|a| (a.amount, a.last, a.start)), [(None, 2, 600), (Some(300), 2, 7), (None, 2, 500)]);
        assert_eq!((all[0].pending, all[0].previous), (None, Some(*b"next")));
        assert_eq!(restart_count(&mut all, &meta(), &at(2999)), 0);
    }

    #[test]
    fn overflow_keeps_the_start() {
        let mut one = auction(Some(u64::MAX), 0, None);
        assert!(restart_one(&mut one));
        assert_eq!((one.start, one.amount), (7, None));
    }

    #[test]
    #[should_panic]
    fn a_token_without_a_row_panics() {
        restart_rows(&mut [Auction { token: 9, ..auction(Some(1), 0, None) }], &meta(), &at(1000));
    }
}
