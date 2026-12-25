//! Arm 24, 0x4479c90. Both averages are sampled on private copies.

use super::{MarketInputs, Moment, PriceInputs, Prices};
use crate::selection::DispatchError::{self, InvalidReference};
use l1_shared::decimal_scaler::{decimal_from_f64, scale_perp_w4};

/// A row at +0x1f8 (relative premium) or +0x238 (book price in decimal units).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MarkAverage {
    pub numerator: f64,
    pub denominator: f64,
    pub window: f64,
    pub samples: u64,
    pub last: Option<Moment>,
}

impl Default for MarkAverage {
    fn default() -> Self {
        // 0x3f187c4 initializes an absent premium row.
        Self {
            numerator: 0.,
            denominator: 0.,
            window: 120.,
            samples: 0,
            last: None,
        }
    }
}

fn difference(now: Moment, previous: Moment) -> (i64, i64) {
    let (day, second, nano) = now.parts();
    let (d, s, n) = previous.parts();
    let seconds = (i64::from(day) - i64::from(d)) * 86_400 + i64::from(second) - i64::from(s);
    (seconds, i64::from(nano) - i64::from(n))
}

fn elapsed(now: Moment, previous: Moment) -> f64 {
    let (mut seconds, mut nanos) = difference(now, previous);
    if nanos < 0 {
        seconds -= 1;
        nanos += 1_000_000_000;
    }
    if seconds < 0 {
        return 0.;
    }
    seconds as f64 + nanos as f64 / 1_000_000_000.
}

impl MarkAverage {
    // 0x38b7814 and 0x452602b share the same elapsed weight and reset rule.
    pub fn sample(&mut self, now: Moment, value: f64) {
        let weight = self.last.map_or(1., |last| elapsed(now, last));
        if !self.window.is_finite() || self.window <= 0. || weight > self.window {
            *self = Self {
                window: if self.window.is_finite() {
                    self.window.max(10.)
                } else {
                    10.
                },
                ..Self::default()
            };
            return;
        }
        self.last = Some(now);
        let decay = 1. - 1. / self.window;
        self.numerator = value.mul_add(weight, self.numerator * decay);
        self.denominator = self.denominator * decay + weight;
        self.samples = self.samples.saturating_add(1);
    }

    fn value(self) -> Option<f64> {
        if !self.window.is_finite()
            || self.window <= 0.
            || (self.samples as f64) < self.window
            || !self.numerator.is_finite()
            || !self.denominator.is_finite()
            || self.denominator.abs() < 1e-15
        {
            return None;
        }
        let value = self.numerator / self.denominator;
        value.is_finite().then_some(value)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PerpBook {
    /// +0x110. Used for the vector alignment check before sampling premiums.
    pub asset: usize,
    /// First signed keys, zero on a missing side.
    pub sides: [i64; 2],
    /// +0x108 is always included in the book median, even when zero.
    pub last: u64,
}

fn mean(a: u64, b: u64) -> u64 {
    (a & b) + ((a ^ b) >> 1)
}

// Both calls to 0x452aec0 have between one and three candidates.
fn median(mut values: [u64; 3], count: usize) -> u64 {
    match count {
        1 => values[0],
        2 => mean(values[0], values[1]),
        3 => {
            values.sort_unstable();
            values[1]
        }
        _ => unreachable!(),
    }
}

impl PerpBook {
    pub fn midpoint(self) -> Option<u64> {
        let [a, b] = self.sides.map(i64::unsigned_abs);
        (a != 0 && b != 0).then(|| mean(a, b))
    }

    pub fn price(self) -> u64 {
        let mut quotes = [self.last, 0, 0];
        let mut count = 1;
        for side in self.sides {
            if side != 0 {
                quotes[count] = side.unsigned_abs();
                count += 1;
            }
        }
        match median(quotes, count) {
            0 => self.last,
            price => price,
        }
    }
}

impl MarketInputs {
    fn current_oracle(&self, now: Moment) -> Option<u64> {
        let (stamp, price) = self.previous_oracle?;
        // 0x37bf4ab compares calendar parts with stamp + 20s, inclusively.
        let (seconds, nanos) = difference(now, stamp);
        (price != 0 && (seconds, nanos) <= (20, 0)).then_some(price)
    }

    fn adjusted(&self, now: Moment, spot: u64, mid: Option<u64>) -> u64 {
        let mut premium = self.premium.unwrap_or_default();
        if let (Some(mid), Some(previous)) = (mid, self.current_oracle(now)) {
            let ratio = mid as f64 / previous as f64 - 1.;
            premium.sample(now, ratio.clamp(-1., 1.));
        }
        // 0x38b71d0 also rounds the converted spot when no premium is usable.
        let change = premium.value().unwrap_or(0.).clamp(-1., 1.);
        (((1. + change) * spot as f64).round() as u64).max(1)
    }

    fn sampled_price(&self, now: Moment, book_price: u64) -> Result<Option<u64>, DispatchError> {
        let Some(mut average) = self.book_average else {
            return Ok(None);
        };
        let digits = 6u8
            .checked_sub(self.size_decimals)
            .ok_or(InvalidReference(0x1d))?;
        let divisor = 10u32.pow(u32::from(digits));
        average.sample(now, book_price as f64 / f64::from(divisor));
        // 0x447a666 and 0x447a677 skip errors and the zero sentinel.
        Ok(average
            .value()
            .and_then(|x| decimal_from_f64(x).ok())
            .and_then(|decimal| scale_perp_w4(decimal, self.size_decimals)?.ok()))
    }
}

impl PriceInputs {
    pub(super) fn marks(
        &self,
        base: usize,
        now: Moment,
        spot: &Prices,
        external: &Prices,
    ) -> Result<Prices, DispatchError> {
        // 0x38b7343 checks the entire key sequence before updating any
        // premium. The later book lookup is by position even on a mismatch.
        let aligned = self.perp_books.len() == self.markets.len()
            && self
                .perp_books
                .iter()
                .enumerate()
                .all(|(i, book)| book.asset == base + i);
        let mut marks = Prices::new();
        for (index, market) in self.markets.iter().enumerate() {
            let key = base + index;
            if self.suppress_missing.contains(&key) {
                continue;
            }
            let spot = spot.get(&key);
            let external = external.get(&key);
            if spot.is_none() && external.is_none() {
                continue;
            }
            let book = self.perp_books.get(index).ok_or(InvalidReference(0x10))?;
            let price = book.price();
            let mut candidates = [price, 0, 0];
            let mut count = 1;
            if let Some(&price) = spot {
                let mid = if aligned { book.midpoint() } else { None };
                candidates[count] = market.adjusted(now, price, mid);
                count += 1;
            }
            if let Some(&price) = external {
                candidates[count] = price;
                count += 1;
            }
            if count == 2 {
                if let Some(price) = market.sampled_price(now, price)? {
                    candidates[count] = price;
                    count += 1;
                }
            }
            let mark = median(candidates, count);
            if mark != 0 {
                marks.insert(key, mark);
            }
        }
        Ok(marks)
    }
}
