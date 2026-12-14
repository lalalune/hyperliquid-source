#![forbid(unsafe_code)]
use exchange::stake_requirement::{
    stake_total_with_report, stake_unit_amount, Chain, StakeRequirement, TAG_OK,
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut values = line.split_whitespace().map(|n| n.parse::<u64>().unwrap());
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
            [values.next().unwrap() as usize];
        let extra = StakeRequirement::ALL
            .get(values.next().unwrap() as usize)
            .copied();
        let input: [u64; 4] = std::array::from_fn(|_| values.next().unwrap());
        assert_eq!(values.next(), None);
        let mut calls = String::new();
        let mut reports = 0;
        let mut items = Vec::new();
        let answer = stake_total_with_report(
            chain,
            extra,
            |kind| {
                calls.push(char::from(b'0' + kind as u8));
                let count = input[kind as usize];
                let effective = count.saturating_add(u64::from(extra == Some(kind)));
                if let Some(n) = effective.checked_mul(stake_unit_amount(kind, chain)) {
                    items.push(n);
                }
                count
            },
            || reports += 1,
        );
        match answer {
            Ok(n) => print!("{TAG_OK} {n} {calls} {reports}"),
            Err(e) => print!("{e} - {calls} {reports}"),
        }
        for item in items {
            print!(" {item}");
        }
        println!();
    }
}
