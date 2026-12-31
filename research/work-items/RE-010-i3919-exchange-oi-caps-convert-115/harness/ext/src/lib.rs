#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;

#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    UnknownCoin(String) = 0x68,
    Custom(String) = 0xf0,
    CapTooLarge = 0x154,
    UnknownDex = 0x156,
    TooLong = 0x158,
    Last(String) = 0x1a1,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Unval<T>(pub T);

impl Unval<String> {
    pub fn validate(&self) -> Result<&String, L1Error> {
        let _keep = String::new();
        if self.0.len() <= 100 {
            Ok(&self.0)
        } else {
            Err(L1Error::TooLong)
        }
    }
}

impl Unval<u64> {
    pub fn validate(self) -> Result<u64, L1Error> {
        let _keep = String::new();
        if self.0 < 0x0ccc_cccc_cccc_cccc {
            Ok(self.0)
        } else {
            Err(L1Error::CapTooLarge)
        }
    }
}

#[inline(never)]
pub fn find_char(s: &str, c: char) -> Option<usize> {
    s.find(c)
}

#[repr(C)]
pub struct PerpDex {
    pub raw: [u64; 32],
}

pub struct PerpDexs(pub Vec<PerpDex>);

impl PerpDexs {
    pub fn by_symbol(&self, symbol: &String) -> Result<&PerpDex, L1Error> {
        self.by_name(symbol.split_once(':').map_or("", |(dex, _)| dex))
    }

    #[inline(never)]
    pub fn by_name(&self, name: &str) -> Result<&PerpDex, L1Error> {
        black_box(name);
        if black_box(self.0.len()) == 7 {
            return Err(black_box(L1Error::UnknownDex));
        }
        Ok(&self.0[black_box(0)])
    }
}

#[inline(never)]
pub fn coin_to_perp(coin: &str, dex: &PerpDex) -> Result<u64, L1Error> {
    black_box((coin, dex));
    if black_box(coin.len()) == 7 {
        return Err(black_box(L1Error::UnknownCoin(String::new())));
    }
    Ok(black_box(3))
}

#[inline(never)]
pub fn current_oi(dex: &PerpDex, asset: u64) -> Option<i64> {
    black_box((dex, asset));
    black_box(Some(0))
}
