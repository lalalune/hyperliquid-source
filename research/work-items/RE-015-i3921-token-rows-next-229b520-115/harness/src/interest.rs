//! Interest history of a token, with amounts in whole tokens.
use crate::l1_map::L1Map;

const fn powers() -> [f64; 256] {
    let mut out = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        out[i] = out[i - 1] * 10.0;
        i += 1;
    }
    out
}
static POWERS_OF_TEN: [f64; 256] = powers();

#[repr(C)]
pub struct Token {
    pub before: [u64; 9],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub after: [u64; 33],
}

#[repr(C)]
pub struct SpotMeta {
    pub before: [u64; 3],
    pub token_infos: Vec<Token>,
}

impl SpotMeta {
    #[inline]
    pub fn wei_scale(&self, token: usize) -> f64 {
        POWERS_OF_TEN[self.token_infos.get(token).unwrap().wei_decimals as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date(pub std::num::NonZeroI32);

#[repr(C)]
pub struct Day {
    pub supply: u64,
    pub rate: f64,
    pub interest: u64,
    pub active: bool,
}

#[repr(C)]
pub struct DayOut {
    pub supply: f64,
    pub rate: f64,
    pub interest: f64,
    pub active: bool,
}

pub fn history(days: &L1Map<Date, Day>, token: &usize, meta: &SpotMeta) -> L1Map<Date, DayOut> {
    days.iter()
        .map(|(date, day)| {
            let scale = meta.wei_scale(*token);
            let out = DayOut { supply: day.supply as f64 / scale, rate: day.rate, interest: day.interest as f64 / scale, active: day.active };
            (*date, out)
        })
        .collect()
}
