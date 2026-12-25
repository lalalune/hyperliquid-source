// SPDX-License-Identifier: MIT
//! Test implementation of the two external spot boundaries.
use super::*;
use std::io::BufRead;

pub(super) fn spot_price(spot: &Spot, asset: usize) -> NonZeroU64 {
    let places = spot.tokens[0]
        .meta
        .wei
        .checked_sub(spot.tokens[asset].meta.size)
        .unwrap();
    NonZeroU64::new(10u64.checked_pow(places.into()).unwrap()).unwrap()
}

pub(super) fn spot_quote(spot: &Spot, token: u64, amount: u64) -> u64 {
    let id = token as usize;
    let px = match &spot.prices {
        Prices::Ring(q) => q.iter().find(|p| p.0 == id).map(|p| p.1),
        Prices::Tree(t) => t.get(&id).copied(),
    }
    .unwrap_or_else(|| spot_price(spot, id))
    .get();
    let scale = if id == 0 {
        1
    } else {
        spot.tokens[id].meta.scale()
    };
    // If the first multiplication overflows, the helper divides before
    // multiplying again. In this case the discarded remainder matters.
    amount
        .checked_mul(px)
        .map(|x| x / scale)
        .or_else(|| (amount / scale).checked_mul(px))
        .filter(|&v| v < u64::MAX / 100)
        .unwrap_or(amount)
}

type Input = [i128; 11];
fn evaluate<const N: usize>(
    v: Input,
    call: fn(u32, usize, u64, u64, &World<N>) -> Result<u64, Error>,
) -> String {
    let [_, kind, asset, bid, px, lots, special, quote, quote_price, hype_price, scale] = v;
    let mut prices = vec![(0, 1), (1, quote_price), (2, hype_price), (3, 99)];
    if special != 3 {
        prices.pop();
    }
    if kind == 3 {
        prices.extend((4..16).map(|i| (i, i as i128 + 800)));
    }
    if kind == 4 {
        prices.clear();
    }
    let prices = prices
        .into_iter()
        .filter_map(|(i, p)| NonZeroU64::new(p as u64).map(|p| (i, p)));
    let prices = if kind >= 2 {
        Prices::Tree(prices.collect())
    } else {
        Prices::Ring(prices.collect())
    };
    let tokens = [(8, 8), (2, 3), (2, 2 + scale as u8)]
        .map(|(size, wei)| Token {
            before: [0; 6],
            meta: Decimals {
                prefix: [0; 3],
                size,
                wei,
            },
            tail: [0; 33],
        })
        .into_iter()
        .collect();
    let spot = Spot {
        head: [0; 3],
        tokens,
        tail: [0; 75],
        prices,
    };
    let dexes = (0..2)
        .map(|k| Clearing {
            before: [0; 11],
            quote: if k == asset / 10000 { quote as u64 } else { 0 },
            after: [0; 150],
        })
        .collect();
    let w = World {
        head: [0; 16],
        special: usize::try_from(special).ok(),
        spot,
        middle: [0; N],
        dexes,
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        call(bid as u32, asset as usize, px as u64, lots as u64, &w)
    }));
    match result {
        Ok(Ok(n)) => format!("1a2 {n}"),
        Ok(Err(e)) => match e {
            Error::Missing => "10a",
            Error::Product => "154",
            Error::Rate => "b6",
            Error::Conversion => "6d",
            _ => unreachable!(),
        }
        .into(),
        Err(e) => {
            let m = e
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| e.downcast_ref::<&str>().copied())
                .unwrap();
            if m.contains("UnknownDex") {
                "!dex".into()
            } else if m.contains("Option::unwrap") {
                "!token".into()
            } else {
                std::panic::resume_unwind(e)
            }
        }
    }
}
pub(super) fn run() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lock().lines() {
        let v: Input = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let row = if v[0] == 0 {
            evaluate(v, small)
        } else {
            evaluate(v, large)
        };
        println!("{row}");
    }
}
