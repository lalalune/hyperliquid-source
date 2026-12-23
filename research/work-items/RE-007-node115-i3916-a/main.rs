mod adl;
use adl::*;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap();
        let residual = next().parse().unwrap();
        let price = next().parse().unwrap();
        let mode = next().parse().unwrap();
        let outer = next() == "1";
        let sequence = next().parse().unwrap();
        let fail: usize = next().parse().unwrap();
        let sizes: Vec<_> = fields
            .map(|v| {
                if v == "_" {
                    None
                } else {
                    Some(v.parse().unwrap())
                }
            })
            .collect();
        let mut s = Sweep {
            residual,
            ranked: (1..=sizes.len()).collect(),
            sequence,
            events: vec![],
        };
        let mut calls = vec![];
        let stop = s.consume(
            price,
            outer,
            mode,
            |i| sizes[i - 1],
            |i, p, d| {
                calls.push(format!("{i}:{p}:{d}"));
                if calls.len() == fail {
                    0x2a2
                } else {
                    0x1a2
                }
            },
        );
        let events: Vec<_> = s
            .events
            .iter()
            .map(|e| {
                let [(a, b), (c, d)] = e.participants;
                format!("{}:{a}:{b}:{c}:{d}:{}:{}", e.sequence, e.lots, e.notional)
            })
            .collect();
        println!(
            "{stop:?} {} {} {} [{}] [{}]",
            s.residual,
            s.ranked.len(),
            s.sequence,
            calls.join(","),
            events.join(",")
        );
    }
}
