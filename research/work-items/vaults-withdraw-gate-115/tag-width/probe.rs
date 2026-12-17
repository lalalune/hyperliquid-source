use std::{collections::BTreeMap, io::BufRead};
use vaults::withdraw::*;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let [tag, early, lock, mode, frac, own, amount, equity] =
            std::array::from_fn(|_| fields.next().unwrap());
        let unlock_time = GateDateTime {
            date_days: 730000,
            seconds: 3700,
            nanos: 5,
        };
        let req = WithdrawGateRequest {
            vault_tag: tag,
            vault_leader_key: [1; 20],
            self_leader_key: [if own == 1 { 50 } else { 2 }; 20],
            depositor: [50; 20],
            child_vaults: vec![[3; 20]],
            request_time: GateDateTime {
                nanos: 5 - early as u32,
                ..unlock_time
            },
            mode,
            requested_amount: amount,
            available_amount: amount,
            enforce_min_remaining: false,
            min_remaining_vault: 0,
            locked_amount: lock as i64,
            kind_flag: false,
        };
        let rows = BTreeMap::from([(
            req.depositor,
            WithdrawDepositor {
                share_fraction: f64::from_bits(frac),
                unlock_time,
            },
        )]);
        let mut keys = vec![];
        let result = evaluate_withdraw_gate(&req, &rows, |a| {
            keys.push(a[0]);
            if a[0] == 1 {
                equity as i64
            } else {
                1_000_000_000
            }
        });
        print!("{keys:?} ");
        match result {
            WithdrawGateOutcome::Rejected { code } => println!("err {code}"),
            WithdrawGateOutcome::Admitted {
                kind,
                shown_ratio,
                taken,
                ratio,
                ..
            } => println!(
                "ok {kind} {} {taken} {}",
                shown_ratio.map_or("None".into(), |v| v.to_bits().to_string()),
                ratio.to_bits()
            ),
            other => panic!("{other:?}"),
        }
    }
}
