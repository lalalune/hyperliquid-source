#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod map;
use map::L1Map;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
type Address = [u8; 20];
#[repr(C)]
struct Token {
    prefix: [u64; 35],
    rate: u64,
    data: [u8; 34],
    address: Option<Address>,
}
#[repr(C)]
pub struct Meta {
    spots: Vec<[u64; 4]>,
    tokens: Vec<Token>,
    other: [u8; 0x2e8 - 0x30],
    classes: L1Map<usize, bool>,
}
fn bounded(x: f64) -> u64 {
    (if !(x < f64::INFINITY) {
        0.0
    } else if x > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        x
    }) as u64
}
fn payout(rate: f64, amount: u64) -> u64 {
    let fraction = rate / 100000.0;
    if fraction <= 1.01 {
        bounded(fraction * amount as f64)
    } else {
        0
    }
}
#[unsafe(no_mangle)]
pub fn recipient(m: &Meta, token: usize, amount: u64) -> Option<(Address, u64)> {
    let row = m.token(token);
    row.address.map(|address| {
        let key = token;
        let found = match &m.classes {
            L1Map::Large(t) => t.contains_key(&key),
            L1Map::Small(q) => q
                .binary_search_by(|(k, _)| k.cmp(&key))
                .ok()
                .and_then(|i| q.get(i))
                .is_some(),
        };
        let rate = match (found, row.rate) {
            (true, 0) => Some(0.0),
            (true, _) => None,
            (false, n) => Some(n as f64),
        };
        let credit = if let Some(r) = rate {
            payout(r, amount)
        } else {
            0
        };
        (address, credit)
    })
}

#[cfg(test)]
mod controls;
