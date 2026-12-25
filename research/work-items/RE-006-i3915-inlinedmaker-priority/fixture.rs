// SPDX-License-Identifier: MIT
// Concrete test providers for the two external spot methods in lib.rs.
// The decimal and overflow fallbacks follow src/node115-assets/src/meta.rs,
// src/exchange/src/{priority,token_scaling}.rs on valid token inputs.
fn spot_price(spot: &Spot, token: usize) -> NonZeroU64 {
    let diff = spot.tokens[0].meta.wei - spot.tokens[token].meta.size;
    NonZeroU64::new(10_u64.pow(diff.into())).unwrap()
}

fn spot_quote(spot: &Spot, token: u64, amount: u64) -> u64 {
    let key = token as usize;
    let price = match &spot.prices {
        Prices::Ring(r) => r.iter().find(|(k, _)| *k == key).map(|pair| pair.1),
        Prices::Tree(m) => m.get(&key).copied(),
    }
    .unwrap_or_else(|| spot_price(spot, key))
    .get();
    let scale = if key == 0 {
        1
    } else {
        spot.tokens[key].meta.scale()
    };
    let converted = match amount.checked_mul(price) {
        Some(n) => Some(n / scale),
        None => (amount / scale).checked_mul(price),
    };
    converted.filter(|n| *n < u64::MAX / 100).unwrap_or(amount)
}

fn main() {
    use std::io::{stdin, BufRead};
    for input in stdin().lock().lines() {
        let fields: Vec<u64> = input
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [bid, asset, price, lots, hype, quote, p1, p2, d1, d2, layout] = fields[..] else {
            panic!("bad row")
        };
        let entries = [1, p1, p2]
            .into_iter()
            .enumerate()
            .filter_map(|(key, n)| NonZeroU64::new(n).map(|v| (key, v)));
        let prices = match layout {
            1 => Prices::Tree(entries.collect()),
            _ => {
                let mut ring = VecDeque::with_capacity(4);
                if layout == 2 {
                    for _ in 0..3 {
                        ring.push_back((9, NonZeroU64::MIN));
                    }
                    for _ in 0..3 {
                        ring.pop_front();
                    }
                }
                ring.extend(entries);
                Prices::Ring(ring)
            }
        };
        let tokens = [0, d1, d2]
            .into_iter()
            .enumerate()
            .map(|(i, d)| {
                let size = if i == 0 { 8 } else { 2 };
                Token {
                    before: [0; 6],
                    meta: Decimals {
                        prefix: [0; 3],
                        size,
                        wei: size + d as u8,
                    },
                    tail: [0; 33],
                }
            })
            .collect();
        let dexes = (0..2)
            .map(|i| Clearing {
                before: [0; 11],
                quote: if i == asset / 10000 { quote } else { 0 },
                after: [0; 150],
            })
            .collect();
        let w = World {
            head: [0; 16],
            special: (hype != 3).then_some(hype as usize),
            spot: Spot {
                head: [0; 3],
                tokens,
                tail: [0; 75],
                prices,
            },
            middle: [0; 0x7c0 - 0x338],
            dexes,
        };
        let (tag, value) = match fill_priority(bid as u32, asset as usize, price, lots, &w) {
            Ok(n) => (0x1a2, n),
            Err(Error::Conversion) => (0x6d, 0),
            Err(Error::Product) => (0x154, 0),
            Err(Error::Rate) => (0xb6, 0),
            Err(Error::Missing) => (0x10a, 0),
            Err(e) => panic!("unexpected result {e:?}"),
        };
        println!("{tag} {value}");
    }
}
