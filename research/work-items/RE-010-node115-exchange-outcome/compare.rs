//! Differential test against the independently authored exchange outcome state.
#![forbid(unsafe_code)]

use exchange::{orchestrator::Exchange, Address};
use std::io::{self, BufRead};

fn address(s: &str) -> Address {
    assert_eq!(s.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        assert!(matches!(fields.next(), Some("0x555d0a0" | "0x555d150")));
        let mut exchange = Exchange::new();
        let state = &mut exchange.outcome;
        let status = fields.next().unwrap().parse().unwrap();
        state.flagged = fields.next().unwrap() == "1";
        let who = fields.next().unwrap();
        let who = (who != "-").then(|| address(who));
        state.affected.extend(fields.map(address));
        let mut log = "0".to_owned();
        let result = state.record_status(status, who, |before, code| {
            log = format!(
                "1 {code} {} {}",
                before.flagged as u8,
                before.affected.len()
            );
        });
        print!(
            "{result} {} {log} {}",
            state.flagged as u8,
            state.affected.len()
        );
        for key in &state.affected {
            print!(" ");
            for b in key {
                print!("{b:02x}");
            }
        }
        println!();
    }
}
