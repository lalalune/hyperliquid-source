use node115_modify_window_admission::cross_summary::*;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let balance = words.next().unwrap().parse().unwrap();
        let cap = words.next().unwrap().parse().unwrap();
        let n: usize = words.next().unwrap().parse().unwrap();
        let prices: Vec<u64> = words.by_ref().take(n).map(|v| v.parse().unwrap()).collect();
        let mut rows = Vec::new();
        while let Some(asset) = words.next() {
            rows.push(Position {
                asset: asset.parse().unwrap(),
                mode: words.next().unwrap().parse().unwrap(),
                leverage: words.next().unwrap().parse().unwrap(),
                size: words.next().unwrap().parse().unwrap(),
            });
        }
        let mut trace = String::new();
        let mut lookup = false;
        let totals = fold(balance, rows.iter().copied(), &prices, cap, |_| {});
        let result = source(
            &[0; 20],
            balance,
            rows,
            &prices,
            cap,
            |_| {
                lookup = true;
                Some(100)
            },
            |event| {
                trace.push(match event {
                    Overflow::Value => 'V',
                    Overflow::Used => 'U',
                    Overflow::Gross => 'G',
                    Overflow::Subtract(
                        node115_modify_window_admission::row_balance::Deduction::Summary,
                    ) => 'A',
                    Overflow::Subtract(_) => 'B',
                })
            },
        );
        match totals {
            Ok(t) => print!("{} {} {} {}", t.value, t.used, t.gross, t.other),
            Err(e) => print!("{e:?}"),
        }
        println!(" {result:?} {}:{trace}", u8::from(lookup));
    }
}
