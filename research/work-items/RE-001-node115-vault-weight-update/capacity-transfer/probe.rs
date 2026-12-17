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
    run: impl FnOnce(&mut BaseLedger, &LedgerInputs<'_>) -> R,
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
    let mut ledger = BaseLedger::default();
    ledger
        .rows
        .extend(base.rows.into_iter().map(|r| (r.key, r.value)));
    let amounts = LedgerInputs {
        parameters: &parameters,
        held: helds.view(),
        third: ThirdAmounts {
            addresses: &ThirdIndex::Tree(thirds),
            factors: &AmountStore::Tree([(0, factor)].into()),
            fallback: &fallback,
        },
    };
    run(&mut ledger, &amounts)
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
        let [delta, mode, n, bal, source, cap, exempt, reserve] =
            std::array::from_fn(|_| f.next().unwrap());
        let mut balance = bal as i64;
        let user = [source as u8; 20];
        let t = Transfer {
            vault: [1; 20],
            source: user,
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
                user,
                Value {
                    ratio: 0.5,
                    tail: [255; 40],
                },
            ),
        ]);
        let events = RefCell::new(String::from("-"));
        snapshot(&mut f, |a, p| {
            let admitted = t.try_admit(
                &map,
                [false, false],
                |k| {
                    a.amount(k, p, |site| {
                        weight(&mut events.borrow_mut(), WeightOverflow::Lookup(k, site))
                    })
                    .map_err(CapacityStop::Position)
                },
                |key| {
                    a.capacity(
                        key,
                        p.parameters,
                        cap as u8,
                        |k| {
                            assert_eq!(k, user);
                            events.borrow_mut().push('P');
                            exempt != 0
                        },
                        |k| {
                            assert_eq!(k, user);
                            events.borrow_mut().push('L');
                            (reserve != u64::MAX).then_some(reserve)
                        },
                        |e| {
                            events.borrow_mut().push(match e {
                                CapacityOverflow::Difference => 'D',
                                CapacityOverflow::Position(BaseOverflow::Signed) => 's',
                                CapacityOverflow::Position(BaseOverflow::Unsigned) => 'u',
                                _ => unreachable!(),
                            })
                        },
                    )
                    .map(|v| {
                        events.borrow_mut().push_str(&format!("[{v}]"));
                        v
                    })
                },
                |e| {
                    events.borrow_mut().push(match e {
                        AdmissionEvent::ChildOverflow => 'C',
                        AdmissionEvent::Log(0x34) => 'X',
                        _ => unreachable!(),
                    })
                },
            );
            let result = match admitted {
                Err(AdmissionStop::Lookup(e)) => Err(Some(e)),
                Err(AdmissionStop::Rejected(0x2d)) => Err(None),
                Err(e) => panic!("{e:?}"),
                Ok(saved) => saved
                    .settle_ledger(&mut balance, a, p, &mut map, [9; 12], |e| {
                        let events = &mut *events.borrow_mut();
                        match e {
                            LedgerEvent::RowOverflow(Movement::Debit(..)) => events.push('d'),
                            LedgerEvent::RowOverflow(Movement::Credit(..)) => events.push('k'),
                            LedgerEvent::Settlement(e) => match e {
                                SettlementEvent::DebitOverflow => events.push('B'),
                                SettlementEvent::CreditOverflow => events.push('A'),
                                SettlementEvent::Weight(w) => weight(events, w),
                                SettlementEvent::Record(RecordOverflow::Unsigned) => {
                                    events.push('U')
                                }
                                SettlementEvent::Record(RecordOverflow::Signed) => events.push('S'),
                            },
                        }
                    })
                    .map_err(|e| Some(CapacityStop::Position(e))),
            };
            let out = match result {
                Ok(x) => x.to_bits().to_string(),
                Err(None) => "reject".into(),
                Err(Some(CapacityStop::RequirementOutOfRange)) => "range".into(),
                Err(Some(CapacityStop::Position(BaseStop::Bounds { index, .. }))) => {
                    format!("bounds{index}")
                }
                Err(Some(CapacityStop::Position(BaseStop::InvalidProduct))) => "unwrap".into(),
                Err(Some(CapacityStop::Position(BaseStop::ZeroDivisor))) => "division".into(),
            };
            print!("{out} {} {balance}", events.into_inner());
            for row in a.rows.values() {
                print!(" {}", row.start);
            }
            print!(" {}", a.members.len());
            for v in [&map[&[7; 20]], &map[&user]] {
                print!(" ");
                for byte in v.ratio.to_le_bytes().into_iter().chain(v.tail) {
                    print!("{byte:02x}");
                }
            }
            println!();
        });
    }
}
