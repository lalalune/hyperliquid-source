use std::io::{self, BufRead};
use weights::{amount::*, *};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let source = [f.next().unwrap() as u8; 20];
        let delta = f.next().unwrap();
        let equity = f.next().unwrap();
        let aux = std::array::from_fn(|_| f.next().unwrap() as u8);
        let ratio = f64::from_le_bytes(std::array::from_fn(|_| f.next().unwrap() as u8));
        let tail = std::array::from_fn(|_| f.next().unwrap() as u8);
        let vault = [3; 20];
        let leader = [7; 20];
        let mut ledger = BaseLedger::default();
        ledger.rows.entry(source).or_default().start = i64::MAX;
        ledger.rows.entry(vault).or_default().start = equity as i64;
        let mut weights = std::collections::BTreeMap::from([(leader, Value { ratio, tail })]);
        let withheld = 0;
        let reserves = ReserveIndex {
            seeds: [0; 2],
            index: AddressIndex {
                rows: &[AddressRow {
                    key: source,
                    cached_hash: 0,
                    value: ReserveValue {
                        opaque: [0; 9],
                        withheld,
                    },
                }],
                buckets: &[],
                controls: &[],
            },
        };
        let inputs = LedgerInputs {
            held: AmountIndex {
                seeds: [0; 2],
                index: AddressIndex {
                    rows: &[],
                    buckets: &[],
                    controls: &[],
                },
                fallback: &Default::default(),
            },
            third: ThirdAmounts {
                addresses: &ThirdIndex::Tree(Default::default()),
                factors: &AmountStore::Tree(Default::default()),
                fallback: &Default::default(),
            },
            parameters: &[],
        };

        let t = Transfer {
            vault,
            source,
            leader,
            mode: 0,
            policy: 1,
            flags: 1,
            children: &[],
            delta: delta as i64,
        };
        let mut out = [0xa5; 36];
        let mut balance = 0;
        t.execute_indexed(
            TransferState {
                ledger: &mut ledger,
                balance: &mut balance,
                weights: &mut weights,
            },
            &inputs,
            1,
            &reserves,
            aux,
            &mut out,
            |_| {},
        )
        .unwrap();
        for b in out {
            print!("{b:02x}")
        }
        for (k, v) in weights {
            for b in k.into_iter().chain(v.ratio.to_le_bytes()).chain(v.tail) {
                print!("{b:02x}")
            }
        }
        println!();
    }
}
