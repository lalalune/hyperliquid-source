use std::{collections::BTreeMap, io::BufRead, sync::OnceLock};
use vaults::{
    weight_update::{amount::*, BaseLedger, LedgerInputs},
    withdraw::*,
};
fn main() {
    let time = GateDateTime {
        date_days: 730000,
        seconds: 3700,
        nanos: 5,
    };
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut iter = line.split_whitespace().map(|x| x.parse::<i64>().unwrap());
        let [tag, mode, own, start, child, held, early, amount, lock] =
            std::array::from_fn(|_| iter.next().unwrap());
        let req = WithdrawGateRequest {
            vault_tag: tag as u64,
            vault_leader_key: [1; 20],
            self_leader_key: [if own == 1 { 50 } else { 2 }; 20],
            depositor: [50; 20],
            child_vaults: vec![[3; 20]],
            request_time: GateDateTime {
                nanos: 5 - early as u32,
                ..time
            },
            mode: mode as u64,
            requested_amount: amount as u64,
            available_amount: 200_000_000,
            enforce_min_remaining: false,
            min_remaining_vault: 0,
            locked_amount: lock,
            kind_flag: false,
        };
        let rows = BTreeMap::from([(
            req.depositor,
            WithdrawDepositor {
                share_fraction: 0.5,
                unlock_time: time,
            },
        )]);
        let mut ledger = BaseLedger::default();
        let vault = ledger.rows.entry([1; 20]).or_default();
        vault.start = start;
        // Include a tagged position + offset in direct mode.
        vault.entries.rows = AmountStore::Tree(BTreeMap::from([(
            0,
            [1 << 32 | 1, 10_000_000, 2, 0, 0, 0, 0, 0],
        )]));
        ledger.rows.entry([3; 20]).or_default().start = child;
        let mut value = HeldFallback::default();
        value.balances = AmountStore::Tree(BTreeMap::from([(0, [held as u64 * 100, 0, 0])]));
        let mut params = [0; 12];
        params[4] = 20_000_000;
        let inputs = LedgerInputs {
            parameters: &[params],
            held: AmountIndex {
                seeds: [0; 2],
                fallback: &OnceLock::new(),
                index: AddressIndex {
                    rows: &[AddressRow {
                        key: [1; 20],
                        cached_hash: 0,
                        value,
                    }],
                    buckets: &[],
                    controls: &[],
                },
            },
            third: ThirdAmounts {
                factors: &AmountStore::Tree(BTreeMap::new()),
                addresses: &ThirdIndex::Tree(BTreeMap::new()),
                fallback: &OnceLock::new(),
            },
        };
        #[cfg(legacy)]
        let result = evaluate_withdraw_gate(&req, &rows, |k| {
            ledger.amount(k, &inputs, |_| unreachable!()).unwrap()
        });
        #[cfg(not(legacy))]
        let result =
            evaluate_ledger_withdrawal(&req, &rows, &ledger, &inputs, |_| unreachable!()).unwrap();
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
