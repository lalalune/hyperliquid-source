use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::sync::OnceLock;
use vaults::split::*;
use vaults::weight_update::amount::*;
fn view<R>(start: i64, shape: u64, fault: u64, id: u8, f: impl FnOnce(SplitAmounts<'_>) -> R) -> R {
    let held = 702;
    let price = 1;
    let key = [id; 20];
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
            [if fault == 3 { 0 } else { 3 << 32 }, 0, 2, 0, 0, 0, 0, 0],
        ),
    ];
    base.entries.rows = if shape == 0 {
        AmountStore::Ring(rows.into())
    } else {
        AmountStore::Tree(rows.into())
    };
    let mut bal = HeldFallback::default();
    bal.balances = AmountStore::Ring([(0, [held, 0, 0])].into());
    let first = OnceLock::new();
    let second = OnceLock::new();
    let third = OnceLock::new();
    let amounts = IndexedAmounts {
        base: AmountIndex {
            index: AddressIndex {
                rows: &[AddressRow {
                    key,
                    value: base,
                    cached_hash: 0,
                }],
                controls: &[],
                buckets: &[],
            },
            seeds: [0; 2],
            fallback: &first,
        },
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

    f(SplitAmounts {
        amounts: &amounts,
        values: &values,
    })
}
use vaults::weight_update::Movement;

struct Ledger {
    second: i64,
    mode: i64,
    trace: Vec<String>,
}

impl SplitLedger for Ledger {
    fn balance(&mut self, key: [u8; 20]) -> i64 {
        let value = if self.trace.is_empty() {
            1000000
        } else {
            self.second
        };
        self.trace.push(format!("B{}={value}", key[0]));
        value
    }
    fn apply(&mut self, movement: Movement, counter: &mut i64) {
        let (op, k, amount) = match movement {
            Movement::Credit(k, a) => ("C", k, a),
            Movement::Debit(k, a) => ("D", k, a),
        };
        self.trace.push(format!("{op}{}={amount}@{counter}", k[0]));
        *counter = match self.mode {
            0 => *counter,
            1 => counter.wrapping_mul(3).wrapping_add(17),
            2 if op == "D" => i64::MIN,
            2 => i64::MAX,
            _ => unreachable!(),
        };
    }
    fn overflow(&mut self, site: CounterOverflow) {
        self.trace.push(format!("{site:?}"));
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<i64>().unwrap());
        let [amount, shape, id, left, right, tag, second_balance, mode, rate] =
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
            counter: 1000000000,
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

        let mut ledger = Ledger {
            second: second_balance,
            mode,
            trace: vec![],
        };
        let run = view(amount, shape as u64, left as u64, id as u8, |first| {
            view(amount, shape as u64, right as u64, id as u8, |second| {
                settle_packed_split(
                    &req,
                    &mut state,
                    first,
                    second,
                    &mut ledger,
                    |_| unreachable!(),
                )
            })
        });
        match run {
            Ok(SplitOutcome::Settled(_)) => print!("ok"),
            Ok(SplitOutcome::InsufficientLiquidBalance) => print!("error"),
            Ok(SplitOutcome::None) => print!("none"),
            Err(stop) => {
                let (phase, key, cause) = match stop {
                    SplitStop::Initial(k, e) => ("first", k, e),
                    SplitStop::AfterDebit(k, e) => ("second", k, e),
                };
                print!("{phase} {} ", key[0]);
                match cause {
                    BaseStop::Bounds { index, partial: t } => print!(
                        "bounds {index} {} {} {} {}",
                        t.total, t.reserve, t.magnitude, t.adjusted_start
                    ),
                    BaseStop::InvalidProduct => print!("InvalidProduct"),
                    BaseStop::ZeroDivisor => print!("ZeroDivisor"),
                }
            }
            _ => unreachable!(),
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
        println!(" [{}]", ledger.trace.join(","));
    }
}
