//! Owned fee-trial state for node115, with a bounded real string parser.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{collections::BTreeMap, vec::Vec};
use node115_daycount_date::node115_date_from_ce_days;
pub type Address = [u8; 20];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Date(i32);
impl Date {
    pub fn from_ce_days(days: i32) -> Option<Self> {
        (node115_date_from_ce_days(days) != 0).then_some(Self(days))
    }
    pub fn ce_days(self) -> i32 {
        self.0
    }
    fn add(self, n: i32) -> Option<Self> {
        Self::from_ce_days(self.0.checked_add(n)?)
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct Trial {
    pub active: [f64; 4],
    pub volume: f64,
    pub requested: [f64; 4],
    pub original: [f64; 4],
    pub end: Option<Date>,
    pub tail: f64,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct User {
    pub custom: Option<Trial>,
    pub last_trial: Option<Date>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub disabled: u8,
    pub default_rates: [f64; 4],
    pub templates: Vec<[f64; 4]>,
    /// Native secondary rows: only their second value is compared.
    pub alternatives: Vec<[f64; 2]>,
    /// Native iteration order, not sorted by this implementation.
    pub discounts: Vec<[f64; 2]>,
    pub users: BTreeMap<Address, User>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Status(u16),
    /// Owned scope failure, not a native status or parser error claim.
    UnsupportedString {
        field: usize,
    },
    DateOverflow,
}

/// The native short decimal branch for optional sign, digits and optional dot.
/// A leading dot needs a digit immediately after it. Once any digit has
/// been read, underscores consume input without changing coefficient or scale.
/// Other native decimal forms and the floating-parser fallback are excluded.
pub fn short_decimal(text: &str) -> Option<f64> {
    if text.is_empty() || text.len() > 17 {
        return None;
    }
    rate_decimal(text)
}

/// Exact decimal subset admitted by the fee converter. A missing value
/// leaves the native floating fallback or an untraced form unresolved.
pub fn rate_decimal(text: &str) -> Option<f64> {
    if text.is_empty() || text.len() > 100 {
        return None;
    }
    let bytes = text.as_bytes();
    let (negative, start) = match bytes[0] {
        b'-' => (true, 1),
        b'+' => (false, 1),
        _ => (false, 0),
    };
    if start == bytes.len() {
        return None;
    }
    let mut n = 0u128;
    let mut scale = 0u32;
    let mut dot = false;
    let mut digits = 0;
    for &c in &bytes[start..] {
        // Both long folds check for remaining input immediately after
        // digit 28, before classifying even a trailing separator.
        if scale == 28 {
            return None;
        }
        if c == b'_' && digits > 0 {
            continue;
        }
        if c == b'.' && !dot {
            dot = true;
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        // The native wide fold rejects a nonzero fourth 32-bit limb.
        // The prior coefficient is at most 96 bits, so this fits u128.
        n = n * 10 + u128::from(c - b'0');
        if n >> 96 != 0 {
            return None;
        }
        digits += 1;
        if dot {
            scale += 1;
        }
    }
    if digits == 0 {
        return None;
    }
    Some(decimal_value(n, scale, negative))
}

#[inline(always)]
fn decimal_value(n: u128, scale: u32, negative: bool) -> f64 {
    let magnitude = if scale == 0 {
        (n as i128) as f64
    } else {
        let denominator = 10u128.pow(scale);
        let whole = n / denominator;
        let remainder = n - whole * denominator;
        let integer = (whole as i128) as f64;
        if remainder == 0 {
            integer
        } else {
            // For scale <= 28 all intermediate powers before the last
            // multiply in 63f0080 are exact (at most 10^16).
            let power = denominator as f64;
            let fraction = (remainder as i128) as f64 / power;
            let scaled = (integer + fraction) * power;
            // 63efe40 adds the predecessor of 0.5 then truncates.
            // At 2^52 and above binary64 values are already integral.
            let rounded = if scaled < 4503599627370496.0 {
                (scaled + f64::from_bits(0x3fdf_ffff_ffff_ffff)) as u64 as f64
            } else {
                scaled
            };
            rounded / power
        }
    };
    // Native parsing normalizes all zero coefficients to positive zero.
    if negative && n != 0 {
        -magnitude
    } else {
        magnitude
    }
}

// 5c43c60 with both precision switches enabled. Nonintegral finite
// binary64 values always have a negative power of two here.
fn fractional_fallback(x: f64) -> f64 {
    let bits = x.to_bits();
    let biased = ((bits >> 52) & 0x7ff) as u32;
    let mut n = u128::from(bits & ((1 << 52) - 1));
    if biased != 0 {
        n |= 1 << 52;
    }
    let mut scale = 0;
    for _ in 0..1075 - biased.max(1) {
        // An odd limb can preserve the half as 5/10 unless the
        // multiply would exceed the three native words.
        if n & 1 != 0 && n * 5 < 1 << 96 {
            n *= 5;
            scale += 1;
        } else {
            n >>= 1;
        }
    }
    // First cap scale, then precision. Both passes round one digit
    // at a time. The scale pass exits on zero before rounding.
    while scale > 28 || (scale > 0 && n >= 1 << 52) {
        if n < 10 {
            return 0.0;
        }
        n = (n + 5) / 10;
        scale -= 1;
    }
    while scale > 0 && n.is_multiple_of(10) {
        n /= 10;
        scale -= 1;
    }
    decimal_value(n, scale, x.is_sign_negative())
}

fn minimum(base: f64, adjusted: f64) -> f64 {
    if adjusted.is_nan() || base < adjusted {
        base
    } else {
        adjusted
    }
}

/// `fees` uses native converter output order, corresponding to input string
/// offsets +0x18, +0x00, +0x48, +0x30. Affiliates are actual owned account keys
/// in caller-supplied order; duplicates and the caller key are retained.
pub fn start(
    state: &mut State,
    user: Address,
    now: Date,
    fees: [&str; 4],
    affiliates: &[Address],
) -> Outcome {
    let special = user == [0xff; 20] || user == [0xfe; 20];
    let (original, volume, tail, active) = if special {
        ([0.0; 4], 0.0, 0.0, false)
    } else {
        match state.users.get(&user).and_then(|u| u.custom.as_ref()) {
            Some(t) => (t.active, t.volume, t.tail, t.end.is_some()),
            None => (state.default_rates, 0.0, 1.0, false),
        }
    };
    if state.disabled != 0 || active {
        return Outcome::Status(0x149 + 4 * u16::from(state.disabled));
    }
    let mut requested = [0.0; 4];
    for (field, text) in fees.iter().enumerate() {
        if text.len() > 100 {
            return Outcome::Status(0x158);
        }
        requested[field] = if let Some(value) = rate_decimal(text) {
            value
        } else {
            // 43099f0 retries the original bytes as binary64.
            // 2^96 takes the divide-by-five branch and restores as 2^96 - 6,
            // which rounds back to 2^96. The next binary64 overflows.
            match text.parse::<f64>() {
                Ok(x) if x.is_finite() && x.abs() <= (1u128 << 96) as f64 => {
                    let integer = (x as i128) as f64;
                    if integer == x {
                        integer
                    } else {
                        fractional_fallback(x)
                    }
                }
                _ => return Outcome::Status(0xb0),
            }
        };
    }
    let mut exact = false;
    let mut prefix = false;
    for t in &state.templates {
        if t[0] == requested[0] && t[2] == requested[2] {
            prefix = true;
            if t[1] == requested[1] && t[3] == requested[3] {
                exact = true;
                break;
            }
        }
    }
    if !(exact
        || prefix
            && state
                .alternatives
                .iter()
                .any(|t| t[1] == requested[1] && t[1] == requested[3]))
    {
        return Outcome::Status(0x14a);
    }
    if let Some(last) = state.users.get(&user).and_then(|u| u.last_trial) {
        let Some(limit) = last.add(90) else {
            return Outcome::DateOverflow;
        };
        if limit.0 > now.0 {
            return Outcome::Status(0x14c);
        }
    }
    let Some(end) = now.add(14) else {
        return Outcome::DateOverflow;
    };
    let mut discount = 0.0;
    for row in &state.discounts {
        if row[0] > volume {
            break;
        }
        discount = row[1];
    }
    let factor = 1.0 - discount;
    let adjusted = requested.map(|v| if v > 0.0 { v * factor } else { v });
    // #115 3c187bb..3c187e0 evaluates both packed differences before
    // reducing. A direct comparison loses overflow on extreme rates.
    let benefits = core::array::from_fn::<_, 4, _>(|i| (original[i] - adjusted[i]).max(0.0) != 0.0);
    if !benefits.into_iter().fold(false, |a, b| a | b) {
        return Outcome::Status(0x14b);
    }
    let trial = Trial {
        active: core::array::from_fn(|i| minimum(original[i], adjusted[i])),
        volume,
        requested,
        original,
        end: Some(end),
        tail,
    };
    for key in affiliates.iter().chain(core::iter::once(&user)) {
        state.users.entry(*key).or_default().custom = Some(trial.clone());
    }
    Outcome::Status(0x1a2)
}
