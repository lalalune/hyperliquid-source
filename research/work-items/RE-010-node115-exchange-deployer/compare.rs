#![forbid(unsafe_code)]
use exchange::outcome::{
    check_outcome_deployer, DeployerError, OutcomeDeployerRecord, OutcomeDeployers, SUCCESS,
};
use exchange::stake_requirement::{count_requirement_units, StakeRequirement, UserStakeSnapshot};
use std::collections::VecDeque;
use std::io::{self, BufRead};

fn key(number: usize, offset: usize) -> [u8; 20] {
    let mut addr = [0x79; 20];
    addr[offset..offset + 2].copy_from_slice(&(number as u16).to_be_bytes());
    addr
}

fn main() {
    for line in io::stdin().lock().lines() {
        let values: Vec<usize> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [kind, n, head, number, offset, flag] = <[_; 6]>::try_from(values).unwrap();
        let user = key(number, offset);
        let entries: Vec<_> = (0..n)
            .map(|i| {
                let addr = key(2 * i + 1, offset);
                let mut record = OutcomeDeployerRecord([0xa5; 0x50]);
                record.0[0x4c] = if addr == user {
                    flag as u8
                } else {
                    (i % 2) as u8
                };
                (addr, record)
            })
            .collect();
        let deployers = if kind == 0 {
            let mut ring = VecDeque::with_capacity(n);
            ring.extend(entries[n - head..].iter().copied());
            ring.extend(entries[..n - head].iter().copied());
            ring.drain(..head);
            ring.extend(entries[n - head..].iter().copied());
            assert_eq!(ring.as_slices().1.len(), head);
            OutcomeDeployers::Small(ring)
        } else {
            OutcomeDeployers::Large(entries.into_iter().collect())
        };
        let result = check_outcome_deployer(&user, &deployers);
        let snapshot = UserStakeSnapshot::<u64> {
            user,
            is_active_outcome_deployer: result.is_err(),
            ..Default::default()
        }
        .with_outcome_deployers(&deployers);
        let count = count_requirement_units(StakeRequirement::OutcomeDeployer, &snapshot, false);
        match result {
            Ok(address) => {
                let payload: String = address.iter().map(|v| format!("{v:02x}")).collect();
                println!("{SUCCESS} {count} {payload}");
            }
            Err(e) => println!("{} {count} {}", DeployerError::TAG, e.message()),
        }
    }
}
