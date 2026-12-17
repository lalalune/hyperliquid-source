use std::io::{self, BufRead};
use std::sync::OnceLock;
use weights::amount::*;

struct Table<T> {
    rows: Vec<AddressRow<T>>,
    tags: Vec<u8>,
    buckets: Vec<usize>,
    seeds: [u64; 2],
    fallback: OnceLock<T>,
}

impl<T> Table<T> {
    fn read(f: &mut impl Iterator<Item = u64>, value: impl Fn() -> T) -> Self {
        let n = f.next().unwrap();
        let seeds = std::array::from_fn(|_| f.next().unwrap());
        let mut tags: Vec<_> = f.take(32).map(|x| x as u8).collect();
        tags.extend_from_within(..16);
        let buckets = f.take(32).map(|x| x as usize).collect();
        let rows = (0..n)
            .map(|_| AddressRow {
                key: std::array::from_fn(|_| f.next().unwrap() as u8),
                value: value(),
                cached_hash: 0,
            })
            .collect();
        Self {
            rows,
            tags,
            buckets,
            seeds,
            fallback: OnceLock::new(),
        }
    }
    fn view(&self) -> AmountIndex<'_, T> {
        AmountIndex {
            index: AddressIndex {
                rows: &self.rows,
                controls: &self.tags,
                buckets: &self.buckets,
            },
            seeds: self.seeds,
            fallback: &self.fallback,
        }
    }
}
use std::cell::RefCell;
use weights::*;
fn snapshot<R>(
    mut f: &mut impl Iterator<Item = u64>,
    run: impl FnOnce(&IndexedAmounts<'_>, &[[u64; 12]]) -> R,
) -> R {
    let mut base = Table::read(&mut f, BaseFallback::default);
    let mut helds = Table::read(&mut f, HeldFallback::default);
    let mut thirds = std::collections::BTreeMap::new();
    let mut parameters = [[0; 12]; 3];
    parameters[1][4] = 5;
    let mut factor = [0; 22];
    for (a, h) in base.rows.iter_mut().zip(&mut helds.rows) {
        let [start, held, x, y, value, tag, div, off, mult, k] =
            std::array::from_fn(|_| f.next().unwrap());
        parameters[2][4] = value;
        factor[15] = y;
        a.value.start = start as i64;
        a.value.entries.rows = AmountStore::Ring(
            [
                (1, [1 | (3 << 32), 7, 2, 0, 0, 0, 0, 0]),
                (k, [tag | (div << 32), off, mult, 0, 0, 0, 0, 0]),
            ]
            .into(),
        );
        h.value.balances = AmountStore::Ring([(0, [held, 0, 0])].into());
        let mut third = ThirdValue::default();
        third.store = AmountStore::Ring([(0, [0, 0, 0, x])].into());
        thirds.insert(a.key, third);
    }
    let fallback = OnceLock::new();
    let amounts = IndexedAmounts {
        base: base.view(),
        held: helds.view(),
        third: ThirdAmounts {
            addresses: &ThirdIndex::Tree(thirds),
            factors: &AmountStore::Tree([(0, factor)].into()),
            fallback: &fallback,
        },
    };
    run(&amounts, &parameters)
}
fn weight(events: &mut String, e: WeightOverflow) {
    match e {
        WeightOverflow::Change(OverflowSite::Total) => events.push('W'),
        WeightOverflow::Change(OverflowSite::ChildAmount) => events.push('C'),
        WeightOverflow::Lookup(key, site) => {
            events.push(char::from(b'0' + key[0]));
            events.push(match site {
                IndexedOverflow::Base(BaseOverflow::Row) => 'R',
                IndexedOverflow::Base(BaseOverflow::Signed) => 'S',
                IndexedOverflow::Base(BaseOverflow::Unsigned) => 'U',
                IndexedOverflow::Amount(AmountOverflow::UnsignedSum) => 'H',
                IndexedOverflow::Amount(AmountOverflow::SignedTotal) => 'T',
            })
        }
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [delta, mode, n, bal, after_debit, after_credit] =
            std::array::from_fn(|_| f.next().unwrap());
        let mut balance = bal as i64;
        let t = Transfer {
            vault: [1; 20],
            source: [8; 20],
            leader: [7; 20],
            mode,
            policy: 1,
            flags: 1,
            children: &[[2; 20], [3; 20], [4; 20]][..n as usize],
            delta: delta as i64,
        };
        let mut map = std::collections::BTreeMap::from([
            (
                [7; 20],
                Value {
                    ratio: 0.5,
                    tail: [42; 40],
                },
            ),
            (
                [8; 20],
                Value {
                    ratio: 0.5,
                    tail: [255; 40],
                },
            ),
        ]);
        let events = RefCell::new(String::from("-"));
        let admitted = snapshot(&mut f, |a, p| {
            t.admit(
                &map,
                [false, false],
                |k| {
                    a.amount_with_parameters(k, p, |site| {
                        weight(&mut events.borrow_mut(), WeightOverflow::Lookup(k, site))
                    })
                },
                |_| delta,
                |e| {
                    assert_eq!(e, AdmissionEvent::ChildOverflow);
                    events.borrow_mut().push('C')
                },
            )
        });
        let result = match admitted {
            Err(AdmissionStop::Lookup(e)) => Err(e),
            Err(e) => panic!("{e:?}"),
            Ok(saved) => snapshot(&mut f, |a, p| {
                saved.settle_indexed(
                    &mut balance,
                    |m, b| {
                        let (label, v) = match m {
                            Movement::Debit(key, x) => {
                                assert_eq!((key, x), ([8; 20], delta));
                                ('D', after_debit)
                            }
                            Movement::Credit(key, x) => {
                                assert_eq!((key, x), ([1; 20], delta));
                                ('K', after_credit)
                            }
                        };
                        events.borrow_mut().push_str(&format!("{label}{b}:"));
                        *b = v as i64;
                    },
                    a,
                    p,
                    &mut map,
                    [9; 12],
                    |e| {
                        let events = &mut *events.borrow_mut();
                        match e {
                            SettlementEvent::DebitOverflow => events.push('B'),
                            SettlementEvent::CreditOverflow => events.push('A'),
                            SettlementEvent::Weight(w) => weight(events, w),
                            SettlementEvent::Record(RecordOverflow::Unsigned) => events.push('U'),
                            SettlementEvent::Record(RecordOverflow::Signed) => events.push('S'),
                        }
                    },
                )
            }),
        };
        let out = match result {
            Ok(x) => x.to_bits().to_string(),
            Err(BaseStop::Bounds { index, .. }) => format!("bounds{index}"),
            Err(BaseStop::InvalidProduct) => "unwrap".into(),
            Err(BaseStop::ZeroDivisor) => "division".into(),
        };
        print!("{out} {} {balance}", events.into_inner());
        for v in map.values() {
            print!(" ");
            for byte in v.ratio.to_le_bytes().into_iter().chain(v.tail) {
                print!("{byte:02x}");
            }
        }
        println!();
    }
}
