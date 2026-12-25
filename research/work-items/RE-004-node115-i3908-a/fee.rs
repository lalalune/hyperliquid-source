#[allow(dead_code)]
#[path = "../../../src/exchange/src/token_scaling.rs"]
mod scaling;
use scaling::{TokenDecimals, scale_div_rounded};
use std::io::{self, BufRead};
use std::num::NonZeroU64;

struct Dex {
    form: u64,
    id: u64,
    collateral: u64,
}

#[derive(Debug)]
enum Plan {
    Overflow,
    NextToken,
    Spot(u64, u64),
    Perp(u64, u64, u64),
}

// One candidate in quote-token iteration. The spot query includes the
// transfer if it shares the fee token. The perp query covers only the fee.
fn choose(
    token: u64,
    decimals: TokenDecimals,
    numerator: u64,
    price: NonZeroU64,
    transfer: (u64, u64),
    dexes: &[Dex],
    fits: impl FnOnce(u64, u64) -> bool,
    mut available: impl FnMut(usize) -> u64,
) -> Plan {
    let scale = decimals.checked_scale().expect("validated metadata");
    let Some(units) = scale_div_rounded(numerator, scale, price, false) else {
        return Plan::Overflow;
    };
    let principal = if transfer.0 == token { transfer.1 } else { 0 };
    let Some(need) = units.checked_add(principal) else {
        return Plan::Overflow;
    };
    if fits(token, need) {
        return Plan::Spot(token, units);
    }
    let debit = units.div_ceil(100);
    for (index, dex) in dexes.iter().enumerate() {
        if dex.form == 1 << 63 && dex.collateral == token && available(index) >= debit {
            return Plan::Perp(dex.id, debit, units);
        }
    }
    Plan::NextToken
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let [numerator, diff, price, sent, amount, fit] =
            std::array::from_fn(|_| fields.next().unwrap());
        let mut rows = vec![];
        let mut limits = vec![];
        while let Some(form) = fields.next() {
            rows.push(Dex {
                form,
                id: fields.next().unwrap(),
                collateral: fields.next().unwrap(),
            });
            limits.push(fields.next().unwrap());
        }
        let mut need = String::from("-");
        let mut probes = String::new();
        let plan = choose(
            1,
            TokenDecimals {
                sz_decimals: 2,
                wei_decimals: 2 + diff as u8,
            },
            numerator,
            NonZeroU64::new(price).unwrap(),
            (sent, amount),
            &rows,
            |token, n| {
                need = format!("{token}/{n}");
                fit != 0
            },
            |i| {
                probes.push_str(&format!("/{i}"));
                limits[i]
            },
        );
        let result = match plan {
            Plan::Overflow => "154".into(),
            Plan::NextToken => "continue".into(),
            Plan::Spot(t, n) => format!("1a2/1/{t}/{n}"),
            Plan::Perp(id, debit, n) => format!("1a2/2/{id}/{debit}/{n}"),
        };
        println!("{need} [{probes}] {result}");
    }
}
