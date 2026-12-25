//! First-party helpers of other crates. None of them has `#[inline]`, so ThinLTO inlines them.
use std::num::NonZeroU64;

static POW10: [f64; 256] = {
    let mut powers = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        powers[i] = powers[i - 1] * 10.0;
        i += 1;
    }
    powers
};

/// One token row, 0x158 bytes. Only the decimals are read here.
#[repr(C)]
pub struct Token {
    head: [u64; 9],
    size_decimals: u8,
    wei_decimals: u8,
    rest: [u8; 0x10e],
}

impl Token {
    pub fn new(wei_decimals: u8) -> Self {
        Self { head: [0; 9], size_decimals: 0, wei_decimals, rest: [0; 0x10e] }
    }
}

#[repr(C)]
pub struct SpotMeta {
    head: [u64; 3],
    pub tokens: Vec<Token>,
}

impl SpotMeta {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self { head: [0; 3], tokens }
    }

    pub fn token(&self, token: usize) -> &Token {
        self.tokens.get(token).unwrap()
    }

    pub fn to_units(&self, token: usize, wei: u64) -> f64 {
        wei as f64 / POW10[self.token(token).wei_decimals as usize]
    }
}

/// Packed date (year, ordinal, flags), seconds of the day and nanoseconds.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Timestamp {
    pub date: i32,
    pub seconds: u32,
    pub nanos: u32,
}

impl Timestamp {
    pub fn unix_seconds(&self) -> i64 {
        let mut year = (self.date >> 13) - 1;
        let mut days = 0;
        if year < 0 {
            let cycles = 1 - year / 400;
            year += 400 * cycles;
            days -= 146_097 * cycles;
        }
        days += (self.date >> 4) & 511;
        let leap = (year * 1461) >> 2;
        let centuries = year / 100;
        let days = days + leap - centuries + (centuries >> 2);
        (days - 719_163) as i64 * 86_400 + self.seconds as i64
    }

    pub fn subsec_millis(&self) -> u32 {
        self.nanos / 1_000_000
    }

    pub fn millis(&self) -> i64 {
        let whole = self.unix_seconds() * 1000;
        whole + self.subsec_millis() as i64
    }
}

/// Auction state of one asset, 0x50 bytes.
#[repr(C)]
pub struct Auction {
    pub amount: Option<u64>,
    pub period: NonZeroU64,
    pub last: u64,
    pub multiplier: u64,
    pub start: u64,
    pub token: usize,
    pub default: u64,
    pub pending: Option<[u8; 4]>,
    pub previous: Option<[u8; 4]>,
}

const _: () = assert!(size_of::<Auction>() == 0x50 && size_of::<Token>() == 0x158);

impl Auction {
    pub fn units(&self, meta: &SpotMeta) -> Option<f64> {
        self.amount.map(|wei| meta.to_units(self.token, wei))
    }

    /// True for the first call in a new period.
    pub fn new_period(&mut self, now: Timestamp) -> bool {
        let period = now.millis().max(0) as u64 / self.period;
        let changed = period > self.last;
        if changed {
            self.last = period;
        }
        changed
    }
}
