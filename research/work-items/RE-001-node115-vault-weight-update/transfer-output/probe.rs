use std::io::{self, BufRead};
use weights::{amount::*, *};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [mode, policy, flags, delta, start, equity, withheld, bal, fill] =
            std::array::from_fn(|_| f.next().unwrap());
        let vault = std::array::from_fn(|_| f.next().unwrap() as u8);
        let source = [8; 20];
        let leader = [7; 20];
        let mut ledger = BaseLedger::default();
        ledger.rows.entry(source).or_default().start = start as i64;
        ledger.rows.entry(vault).or_default().start = equity as i64;
        let mut weights = std::collections::BTreeMap::from([
            (
                source,
                Value {
                    ratio: 0.5,
                    tail: [255; 40],
                },
            ),
            (
                leader,
                Value {
                    ratio: 0.5,
                    tail: [42; 40],
                },
            ),
        ]);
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
            mode,
            policy: policy as u8,
            flags: flags as u8,
            children: &[],
            delta: delta as i64,
        };
        let mut balance = bal as i64;
        let mut out = [fill as u8; 48];
        let mut logged = false;
        let state = TransferState {
            ledger: &mut ledger,
            balance: &mut balance,
            weights: &mut weights,
        };
        let result = t.execute_indexed(
            state,
            &inputs,
            1,
            &reserves,
            [9; 12],
            (&mut out[..36]).try_into().unwrap(),
            |e| {
                if let TransferEvent::Admission(LedgerAdmissionEvent::Guard(AdmissionEvent::Log(
                    0x34,
                ))) = e
                {
                    logged = true
                }
            },
        );
        let stop = match result {
            Ok(()) => 0,
            Err(TransferStop::NegativeAmount) => 1,
            _ => panic!(),
        };
        print!(
            "{stop} {} {balance} {} {} {} ",
            logged as u8,
            ledger.rows[&source].start,
            ledger.rows[&vault].start,
            ledger.members.len()
        );
        for b in out.iter().chain(&weights[&source].tail) {
            print!("{b:02x}")
        }
        println!();
    }
}
