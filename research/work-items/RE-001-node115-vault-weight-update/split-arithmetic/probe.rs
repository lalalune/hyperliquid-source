use std::io::{self, BufRead};
use vaults::split::*;
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|x| x.parse::<i128>().unwrap());
        let [owner, child, ratio, rate, balance, limit, counter, basis, net, replace] =
            std::array::from_fn(|_| it.next().unwrap());
        let req = SplitRequest {
            vault_tag: 2,
            vault: [0; 20],
            leader: [7; 20],
            depositor: [3; 20],
            child_vaults: vec![[1; 20], [5; 20]],
            ratio: f64::from_bits(ratio as u64),
            commission_rate: f64::from_bits(rate as u64),
            limit: limit as i64,
            first_balance: balance as i64,
            second_balance: i64::MAX,
        };
        let mut state = SplitState {
            counter: counter as i64,
            entries: [(
                req.depositor,
                SplitEntry {
                    share_fraction: 0.9,
                    basis_units: basis as i64,
                    net_slot: net as i64,
                },
            )]
            .into(),
        };
        let mut events: Vec<String> = vec![];
        let equity = |key: [u8; 20]| match key[0] {
            0 => owner as i64,
            1 => child as i64,
            _ => 0,
        };
        let apply = |s: &mut SplitState, k, _, _| {
            s.entries.get_mut(&k).unwrap().basis_units = replace as i64;
        };
        #[cfg(baseline)]
        let result = execute_vault_split(&req, &mut state, equity, apply);
        #[cfg(not(baseline))]
        let result = {
            let mut balances = [req.first_balance, req.second_balance].into_iter();
            let mut base = vaults::weight_update::BaseLedger::default();
            let mut ledger = SplitBase {
                base: &mut base,
                available: |_| balances.next().unwrap(),
                report: |e| {
                    events.push(match e {
                        SplitOverflow::Arithmetic(a) => format!("{a:?}"),
                        SplitOverflow::Counter(a) => format!("{a:?}"),
                        SplitOverflow::Row(_) => unreachable!(),
                    })
                },
            };
            execute_split_with_ledger(&req, &mut state, equity, apply, &mut ledger)
        };
        let row = state.entries[&req.depositor];
        match result {
            SplitOutcome::Settled(r) => print!(
                "ok {} {} {} {} {}",
                r.limit_usd.to_bits(),
                r.leader_commission_usd.to_bits(),
                r.closing_gap_usd.to_bits(),
                r.basis_units_usd.to_bits(),
                r.depositor_keep_usd.to_bits()
            ),
            SplitOutcome::None => print!("none"),
            _ => panic!(),
        }
        println!(
            " {} {} {} [{}]",
            state.counter,
            row.basis_units,
            row.net_slot,
            events.join(",")
        );
    }
}
