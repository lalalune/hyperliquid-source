use std::io::{self, BufRead};
use std::sync::OnceLock;
use vaults::amount::*;
use vaults::weight_update::amount::*;
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [start, held, shape, fault, price] = std::array::from_fn(|_| args.next().unwrap());
        let key = [1; 20];
        let [initial, delta, mode, who, n] = std::array::from_fn(|_| args.next().unwrap());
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
                        key: [if held == 701 { 2 } else { 1 }; 20],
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
        let mut trace = String::from("-");
        use vaults::weight_update::{AmountOwner, OverflowSite};
        let children = [[0; 20], [1; 20], [2; 20]];
        let owner = AmountOwner {
            key: [who as u8; 20],
            mode: mode as u32,
            children: Some(&children[..n as usize]),
        };
        let change = prepare_packed_weight(
            initial as i64,
            delta as i64,
            owner,
            &amounts,
            &values,
            |e| {
                use WeightDiagnostic::*;
                trace.push(match e {
                    Weight(OverflowSite::Total) => 'W',
                    Weight(OverflowSite::ChildAmount) => 'C',
                    Conversion(k, site) => {
                        assert_eq!(k, key);
                        match site {
                            BaseOverflow::Row => 'O',
                            BaseOverflow::Signed => 'S',
                            BaseOverflow::Unsigned => 'U',
                        }
                    }
                    Settlement(k, vaults::amount::AmountOverflow::Total) => {
                        assert_eq!(k, key);
                        'T'
                    }
                    Settlement(_, _) => unreachable!(),
                });
            },
        );
        let end = match change {
            Ok(_) => "join".into(),
            Err((k, stop)) => format!(
                "{} {}",
                k[0],
                match stop {
                    BaseStop::Bounds { .. } => "bounds",
                    BaseStop::InvalidProduct => "unwrap",
                    BaseStop::ZeroDivisor => "divide",
                }
            ),
        };
        println!(
            "{trace} {}{}{} {end}",
            first.get().is_some() as u8,
            second.get().is_some() as u8,
            third.get().is_some() as u8
        );
    }
}
