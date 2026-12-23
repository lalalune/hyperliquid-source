// MIT. Row preparation in the #115 impl_trading.rs:903 caller.
use node115_assets::{Ntl, Px, Sz, Szi};
use std::io::{self, BufRead};

#[derive(Debug)]
pub struct Prepared {
    pub negative: bool,
    pub price: Px,
    pub size: Sz,
    pub notional: Option<Ntl>,
    pub subtraction_overflow: bool,
}

// Assigned before scanning individual rows, including zero-size rows.
pub fn reserve_ids(next: &mut u64, count: usize) -> Vec<u64> {
    (0..count)
        .map(|_| {
            let current = *next;
            *next = current.saturating_add(1);
            current
        })
        .collect()
}

pub fn prepare(size: Szi, value: i64, divisor: u64, scale: i64) -> Option<Prepared> {
    if size == Szi::ZERO {
        return None;
    }
    let negative = size.sign_class() == 1;
    let ratio = if divisor == 0 {
        0.0
    } else {
        value.unsigned_abs() as f64 / divisor as f64
    };
    let adjustment = (scale as f64 * ratio) as i64;
    let difference = value.saturating_sub(adjustment);
    let directed = if negative {
        difference.min(-1)
    } else {
        difference.max(1)
    };
    let size = Sz(size.raw().unsigned_abs());
    let price = Px((directed.unsigned_abs() / size.0).max(1));
    let notional = price.checked_mul_sz(size).filter(|p| p.0 < i64::MAX as u64);
    Some(Prepared {
        negative,
        price,
        size,
        notional,
        subtraction_overflow: value.checked_sub(adjustment).is_none(),
    })
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let mut next: u64 = args.next().unwrap().parse().unwrap();
        let count = args.next().unwrap().parse().unwrap();
        let ids = reserve_ids(&mut next, count);
        println!("{next} {ids:?}");
        for id in ids {
            let mut read = || args.next().unwrap().parse::<i128>().unwrap();
            let result = prepare(
                Szi(read().try_into().unwrap()),
                read().try_into().unwrap(),
                read().try_into().unwrap(),
                read().try_into().unwrap(),
            );
            match result {
                None => println!("{id} skip"),
                Some(r) => println!(
                    "{id} {} {} {} {} {}",
                    r.negative as u8,
                    r.price.0,
                    r.size.0,
                    r.subtraction_overflow as u8,
                    r.notional.map_or("limit".into(), |n| n.0.to_string())
                ),
            }
        }
        assert!(args.next().is_none());
    }
}
