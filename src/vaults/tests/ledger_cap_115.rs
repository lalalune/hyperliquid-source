//! Static #115 traces from RE-001-i3925-pair23-A-vaults. The gate and
//! 0x44abfb0 each read equity, including on some ultimately rejected paths.
use std::{collections::BTreeMap, sync::OnceLock};
use vaults::{
    lifecycle::LeaderOverflow,
    weight_update::{amount::*, BaseLedger, LedgerInputs},
    withdraw::*,
};

fn event_code(event: WithdrawDiagnostic) -> char {
    match event {
        WithdrawDiagnostic::ChildSum(key) => {
            assert_eq!(key, [3; 20]);
            'C'
        }
        WithdrawDiagnostic::Leader(LeaderOverflow::FollowerEquity) => 'F',
        WithdrawDiagnostic::Leader(LeaderOverflow::Reserve) => 'R',
        other => panic!("unexpected row diagnostic {other:?}"),
    }
}

#[test]
fn ledger_cap_and_gate_report_saturations_in_call_order() {
    let inputs = LedgerInputs {
        held: AmountIndex {
            seeds: [0; 2],
            fallback: &OnceLock::new(),
            index: AddressIndex {
                rows: &[],
                buckets: &[],
                controls: &[],
            },
        },
        third: ThirdAmounts {
            factors: &AmountStore::Tree(BTreeMap::new()),
            addresses: &ThirdIndex::Tree(BTreeMap::new()),
            fallback: &OnceLock::new(),
        },
        parameters: &[],
    };
    let time = GateDateTime {
        date_days: 730001,
        seconds: 0,
        nanos: 0,
    };
    let table = include_str!("ledger_cap_115.tsv");
    assert_eq!(table.lines().skip(1).count(), 114);
    for row in table.lines().skip(1) {
        let fields: Vec<_> = row.split_whitespace().collect();
        assert_eq!(fields.len(), 10);
        let req = WithdrawGateRequest {
            vault_tag: fields[0].parse().unwrap(),
            vault_leader_key: [1; 20],
            self_leader_key: [if fields[3] == "1" { 50 } else { 2 }; 20],
            depositor: [50; 20],
            child_vaults: vec![[3; 20]],
            request_time: time,
            mode: 0,
            requested_amount: 0,
            available_amount: 0,
            enforce_min_remaining: false,
            min_remaining_vault: 0,
            locked_amount: 1_000_000_000,
            kind_flag: false,
        };
        let mut ledger = BaseLedger::default();
        ledger.rows.entry([1; 20]).or_default().start = fields[1].parse().unwrap();
        ledger.rows.entry([3; 20]).or_default().start = fields[2].parse().unwrap();
        let mut users = BTreeMap::new();
        if fields[4] == "1" {
            users.insert(
                req.depositor,
                WithdrawDepositor {
                    share_fraction: f64::from_bits(fields[5].parse().unwrap()),
                    unlock_time: time,
                },
            );
        }
        let mut trace = String::new();
        let cap = max_ledger_withdrawable(&req, &users, &ledger, &inputs, |event| {
            trace.push(event_code(event))
        })
        .unwrap();
        assert_eq!(cap, fields[6].parse::<u64>().unwrap(), "{row}");
        assert_eq!(trace, fields[7].trim_matches('-'), "{row}");
        trace.clear();
        let gate = evaluate_ledger_withdrawal(&req, &users, &ledger, &inputs, |event| {
            trace.push(event_code(event))
        })
        .unwrap();
        let status = match gate {
            WithdrawGateOutcome::Admitted { .. } => "ok".to_string(),
            WithdrawGateOutcome::Rejected { code } => code.to_string(),
            other => panic!("unexpected outcome {other:?} for {row}"),
        };
        assert_eq!(status, fields[8], "{row}");
        assert_eq!(trace, fields[9].trim_matches('-'), "{row}");
    }
}
