use std::io::{self, BufRead};
use weights::{amount::*, *};
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let delta = f.next().unwrap() as i64;
        let start = f.next().unwrap() as i64;
        let source = std::array::from_fn(|_| f.next().unwrap() as u8);
        let seeds = std::array::from_fn(|_| f.next().unwrap());
        let mut controls: Vec<_> = f.by_ref().take(32).map(|x| x as u8).collect();
        controls.extend_from_within(..16);
        let buckets: Vec<_> = f.by_ref().take(32).map(|x| x as usize).collect();
        let rows: Vec<_> = (0..f.next().unwrap())
            .map(|_| AddressRow {
                key: std::array::from_fn(|_| f.next().unwrap() as u8),
                cached_hash: 0xa5a5a5a5a5a5a5a5,
                value: ReserveValue {
                    opaque: [0xa5a5a5a5a5a5a5a5; 9],
                    withheld: f.next().unwrap(),
                },
            })
            .collect();
        assert!(f.next().is_none());
        let reserves = ReserveIndex {
            seeds,
            index: AddressIndex {
                rows: &rows,
                buckets: &buckets,
                controls: &controls,
            },
        };
        let mut ledger = BaseLedger::default();
        ledger.rows.entry(source).or_default().start = start;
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
            vault: [1; 20],
            source,
            leader: [7; 20],
            mode: 0,
            policy: 1,
            flags: 1,
            children: &[],
            delta,
        };
        let answer = std::panic::catch_unwind(|| {
            let mut events = vec![];
            let admitted =
                t.admit_indexed(&Default::default(), &ledger, &inputs, 1, &reserves, |e| {
                    events.push(e)
                });
            let capacity = ledger
                .capacity(
                    source,
                    &[],
                    1,
                    |k| reserve_exempt(&k),
                    |k| reserves.lookup(&k),
                    |_| unreachable!(),
                )
                .unwrap();
            (capacity, admitted, events)
        });
        match answer {
            Err(e) => {
                assert!(e
                    .downcast_ref::<String>()
                    .unwrap()
                    .contains("index out of bounds"));
                println!("bounds")
            }
            Ok((capacity, result, events)) => {
                let outcome = match result {
                    Ok(_) => "ok",
                    Err(AdmissionStop::Rejected(0x2d)) => "reject",
                    Err(AdmissionStop::NegativeAmountPanic) => "negative",
                    _ => panic!(),
                };
                assert_eq!(
                    events,
                    if outcome == "reject" {
                        vec![LedgerAdmissionEvent::Guard(AdmissionEvent::Log(0x34))]
                    } else {
                        vec![]
                    }
                );
                println!("{capacity} {outcome}")
            }
        }
    }
}
