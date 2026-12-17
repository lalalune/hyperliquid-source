use std::io::{self, BufRead};
use std::sync::OnceLock;
use weights::amount::*;
use weights::{AmountOwner, WeightChange};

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

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|w| w.parse::<u64>().unwrap());
        let key = std::array::from_fn(|_| f.next().unwrap() as u8);
        let [start, held, x, y, mode] = std::array::from_fn(|_| f.next().unwrap());
        let first = Table::read(&mut f, || {
            let mut cell = BaseFallback::default();
            cell.start = start as i64;
            cell
        });
        let second = Table::read(&mut f, || {
            let mut row = HeldFallback::default();
            row.balances = AmountStore::Ring([(0, [held, 0, 0])].into());
            row
        });
        assert!(f.next().is_none());
        let mut addr = key;
        addr[19] ^= (mode & 1) as u8;
        let mut row = ThirdValue::default();
        row.store = AmountStore::Ring([(0, [0, 0, 0, x])].into());
        let addresses = if mode & 2 == 0 {
            ThirdIndex::Tree([(addr, row)].into())
        } else {
            ThirdIndex::Ring([(addr, row)].into())
        };
        let mut factor = [0; 22];
        factor[15] = y;
        let fallback = OnceLock::new();
        let amounts = IndexedAmounts {
            base: first.view(),
            held: second.view(),
            third: ThirdAmounts {
                addresses: &addresses,
                factors: &AmountStore::Tree([(0, factor)].into()),
                fallback: &fallback,
            },
        };
        let owner = AmountOwner {
            key,
            mode: 0,
            children: None,
        };
        let mut events = String::from("-");
        let mut result = None;
        let _change = WeightChange::prepare_with_lookups(
            0,
            1,
            owner,
            |k| {
                let value = amounts.amount(
                    k,
                    |_| unreachable!(),
                    |site| {
                        events.push(match site {
                            AmountOverflow::UnsignedSum => 'U',
                            AmountOverflow::SignedTotal => 'S',
                        })
                    },
                );
                assert!(result.replace(value).is_none());
                value
            },
            |_| unreachable!(),
        );
        assert!(
            first.fallback.get().is_some()
                && second.fallback.get().is_some()
                && fallback.get().is_some()
        );
        println!("{} {events}", result.unwrap());
    }
}
