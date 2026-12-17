use availability::Availability;
use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::sync::OnceLock;
use vaults::split::*;
use vaults::weight_update::amount::*;
use vaults::weight_update::{BaseLedger, LedgerInputs, Movement};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<i64>().unwrap());
        let [amount, shape, child, cap, reserve, tag, mult, mode, rate, fault] =
            std::array::from_fn(|_| it.next().unwrap());
        let req = SplitRequest {
            vault_tag: tag as u64,
            vault: [0; 20],
            leader: [7; 20],
            depositor: [3; 20],
            child_vaults: vec![[1; 20], [5; 20]],
            ratio: 0.25,
            commission_rate: f64::from_bits(rate as u64),
            limit: 100000000,
            first_balance: -1,
            second_balance: -1,
        };
        let mut state = SplitState {
            counter: if mode == 2 { i64::MAX } else { 1000000000 },
            entries: BTreeMap::from([(
                req.depositor,
                SplitEntry {
                    share_fraction: 0.9,
                    basis_units: 5000,
                    net_slot: 4000,
                },
            )]),
        };
        {
            state.entries.insert(
                [5; 20],
                SplitEntry {
                    share_fraction: 0.125,
                    basis_units: 7000,
                    net_slot: -90,
                },
            );
        }

        let start = amount;
        let key = req.vault;
        let held = 702;
        let price = 1;

        let mut values = [[0; 12]; 2];
        values[0][4] = price;
        values[1][4] = if fault == 2 { 1 << 63 } else { 5 };
        let mut base = BaseFallback::default();
        base.start = start as i64;
        let rows = [
            (0, [1 << 32, 0, 1, 0, 0, 0, 0, 0]),
            (10000, [1 + (1 << 32), 17, 1, 0, 0, 0, 0, 0]),
            (20000, [1 << 32, 0, 1, 0, 0, 0, 0, 0]),
            (
                if fault == 1 { 30002 } else { 30001 },
                [
                    if fault == 3 { 0 } else { 3 << 32 },
                    0,
                    mult as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            ),
        ];
        base.entries.rows = if shape == 0 {
            AmountStore::Ring(rows.into())
        } else {
            AmountStore::Tree(rows.into())
        };
        let mut bal = HeldFallback::default();
        bal.balances = AmountStore::Ring([(0, [held, 0, 0])].into());
        let mut ledger = BaseLedger::default();
        ledger.rows.insert(key, base);
        ledger.rows.entry([1; 20]).or_default().start = child;
        let mut base = ledger;
        let second = OnceLock::new();
        let third = OnceLock::new();
        let inputs = LedgerInputs {
            parameters: &values,
            held: AmountIndex {
                index: AddressIndex {
                    rows: &[AddressRow {
                        key: key,
                        value: bal,
                        cached_hash: 0,
                    }],
                    controls: &[],
                    buckets: &[],
                },
                seeds: [0; 2],
                fallback: &second,
            },
            third: ThirdAmounts {
                addresses: &ThirdIndex::Ring(Default::default()),
                factors: &AmountStore::Ring(Default::default()),
                fallback: &third,
            },
        };

        if mode > 0 {
            for key in [req.leader, req.depositor] {
                base.rows.entry(key).or_default().start = i64::MAX - 1;
            }
        }
        let mut trace = vec![];
        let reserves = BTreeMap::from([(key, reserve as u64)]);
        let run = settle_live_split(
            &req,
            &mut state,
            &mut base,
            &inputs,
            Availability {
                cap: cap as u8,
                reserves: &reserves,
            },
            |e| {
                trace.push(match e {
                    LiveDiagnostic::Availability(availability::Diagnostic::Difference) => {
                        "D".into()
                    }
                    LiveDiagnostic::Split(event) => match event {
                        SplitOverflow::Row(Movement::Credit(k, _)) => format!("C{}", k[0]),
                        SplitOverflow::Row(Movement::Debit(k, _)) => format!("D{}", k[0]),
                        SplitOverflow::Counter(site) => format!("{site:?}"),
                        SplitOverflow::Arithmetic(site) => panic!("unexpected {site:?}"),
                    },
                    _ => panic!("unexpected {e:?}"),
                });
            },
        );
        match run {
            Ok(SplitOutcome::Settled(r)) => print!(
                "ok {} {} {} {} {}",
                r.limit_usd.to_bits(),
                r.leader_commission_usd.to_bits(),
                r.closing_gap_usd.to_bits(),
                r.basis_units_usd.to_bits(),
                r.depositor_keep_usd.to_bits()
            ),
            Ok(SplitOutcome::None) => print!("none"),
            Err(LiveStop::Availability(availability::Stop::Position(BaseStop::ZeroDivisor))) => {
                print!("division")
            }
            Err(LiveStop::Amount(SplitStop::Initial(_, BaseStop::InvalidProduct))) => {
                print!("product")
            }
            _ => panic!("{run:?}"),
        }
        print!(" {}", state.counter);
        for row in state.entries.values() {
            print!(
                " {} {} {}",
                row.share_fraction.to_bits(),
                row.basis_units,
                row.net_slot
            );
        }
        for key in [req.vault, req.leader, req.depositor] {
            print!(
                " {}:{}",
                base.rows
                    .get(&key)
                    .map_or("-".into(), |r| r.start.to_string()),
                base.members.contains(&key) as u8
            );
        }
        println!(" [{}]", trace.join(","));
    }
}
