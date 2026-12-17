//! `withdraw3` against the interpreted #115 code.
//!
//! Each row of `oracle.tsv` is one withdrawal that tools/x86_115.py ran through
//! the target bytes of `0x2c3edb0` and its callees.

use std::{collections::BTreeMap, str::FromStr};

use action_dispatch::{
    selection::DispatchError,
    withdraw::{check, Account, Gate, Refusal, Request, Time, Withdrawal},
};
use node115_staking::{EpochSnapshot, ValidatorEntry};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-011-node115-withdraw3/oracle.tsv");

fn list<T: FromStr>(text: &str) -> Vec<T>
where
    T::Err: std::fmt::Debug,
{
    if text == "-" {
        return vec![];
    }
    text.split(',').map(|part| part.parse().unwrap()).collect()
}

fn time(text: &str) -> Time {
    let parts: Vec<i64> = list(text);
    (parts[0] as i32, parts[1] as u32, parts[2] as u32)
}

fn changes(w: &Withdrawal) -> String {
    let shares: Vec<_> =
        w.fee.validators.iter().map(|(user, share)| format!("{}={share}", user[0])).collect();
    let shares = if shares.is_empty() { "-".into() } else { shares.join(",") };
    let to: String = w.destination.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{} {} {to} {} {shares} {}", w.amount, w.net, w.nonce, w.fee.rest)
}

#[test]
fn every_row_matches_the_target() {
    let mut lines = ORACLE.lines();
    let names: Vec<_> = lines.next().unwrap().split('\t').collect();
    let (mut accepted, mut refused) = (0, 0);
    for line in lines {
        let row: BTreeMap<_, _> = names.iter().copied().zip(line.split('\t')).collect();
        assert_eq!(row.len(), names.len(), "{line}");
        let number = |name: &str| row[name].parse::<u64>().unwrap();
        let request = Request {
            destination: row["destination"],
            amount: row["amount"],
            time: number("time"),
        };
        let gate = Gate {
            now: time(row["now"]),
            height: number("height"),
            open_time: time(row["open_time"]),
            open_height: number("open_height"),
            base_height: number("base"),
            latched: number("latched") == 1,
            latch_ignored: number("ignored") == 1,
            bridge_balance: number("balance"),
            bridge_reserve: (row["reserve"] != "none").then(|| number("reserve")),
            fee: number("fee"),
        };
        let account =
            Account { last_nonce: number("last"), withdrawable: number("withdrawable") };
        let epoch = (row["stakes"] != "none").then(|| {
            let entry = |(index, stake)| ValidatorEntry {
                key: [0x81 + index as u8; 32],
                signer: [1 + index as u8; 20],
                hot_address: [0x70; 20],
                stake,
            };
            let mut entries: Vec<_> =
                list(row["stakes"]).into_iter().enumerate().map(entry).collect();
            // The target walks the keys in order, whatever the order here.
            entries.reverse();
            EpochSnapshot { epoch: 7, entries }
        });
        let result = match check(&request, &gate, &account, epoch.as_ref()) {
            Ok(withdrawal) => ("ok".to_owned(), changes(&withdrawal)),
            Err(Refusal::NotOpen { overdue }) => (format!("0x79:{}", overdue as u8), "-".into()),
            Err(Refusal::Other(DispatchError::Rejected(tag))) => (format!("{tag:#x}"), "-".into()),
            Err(other) => panic!("{}: {other:?}", row["scenario"]),
        };
        if result.0 == "ok" {
            accepted += 1;
        } else {
            refused += 1;
        }
        assert_eq!((&*result.0, &*result.1), (row["result"], row["changes"]), "{}", row["scenario"]);
    }
    assert_eq!((accepted, refused), (93, 135));
}
