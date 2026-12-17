use std::collections::BTreeMap;
use std::io::{self, BufRead};
use vaults::split::*;

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<i64>().unwrap());
        let [amount, ratio, share, first_balance, second_balance, n, tag] =
            std::array::from_fn(|_| it.next().unwrap());
        let req = SplitRequest {
            vault_tag: tag as u64,
            vault: [0; 20],
            leader: [7; 20],
            depositor: [3; 20],
            child_vaults: vec![[1; 20], [5; 20]],
            ratio: f64::from_bits(ratio as u64),
            commission_rate: 0.1,
            limit: 100000000,
            first_balance,
            second_balance,
        };
        let mut state = SplitState {
            counter: 1000000000,
            entries: BTreeMap::from([(
                req.depositor,
                SplitEntry {
                    share_fraction: f64::from_bits(share as u64),
                    basis_units: 5000,
                    net_slot: 4000,
                },
            )]),
        };
        if n == 2 {
            state.entries.insert(
                [5; 20],
                SplitEntry {
                    share_fraction: 0.125,
                    basis_units: 7000,
                    net_slot: -90,
                },
            );
        }
        let mut keys = String::new();
        let status = match execute_reweighted_split(
            &req,
            &mut state,
            |k| {
                keys.push(char::from(b'0' + k[0]));
                match k[0] {
                    0 => amount,
                    1 => 3000000,
                    5 => 1000000,
                    _ => unreachable!(),
                }
            },
            |_| {},
        ) {
            SplitOutcome::Settled(_) => "ok",
            SplitOutcome::None => "none",
            SplitOutcome::InsufficientLiquidBalance => "error",
            _ => unreachable!(),
        };
        print!("{status} {keys} {}", state.counter);
        for row in state.entries.values() {
            print!(
                " {} {} {}",
                row.share_fraction.to_bits(),
                row.basis_units,
                row.net_slot
            );
        }
        println!();
    }
}
