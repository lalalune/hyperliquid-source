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

use weights::{OverflowSite, Value, WeightOverflow};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let [initial, delta, mode, count] = std::array::from_fn(|_| f.next().unwrap());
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
        let owner = AmountOwner {
            key: [1; 20],
            mode: mode as u32,
            children: Some(&[[2; 20], [3; 20], [4; 20]][..count as usize]),
        };
        let mut events = String::from("-");
        let result = WeightChange::prepare_indexed(
            initial as i64,
            delta as i64,
            owner,
            &amounts,
            &parameters,
            |e| match e {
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
            },
        );
        let mut map = std::collections::BTreeMap::from([(
            [1; 20],
            Value {
                ratio: 0.5,
                tail: [42; 40],
            },
        )]);
        let output = match result {
            Ok(change) => {
                change.write_back(&mut map, [4; 20], [9; 12]);
                "ok".to_string()
            }
            Err(BaseStop::Bounds { index, .. }) => format!("bounds{index}"),
            Err(BaseStop::InvalidProduct) => "unwrap".into(),
            Err(BaseStop::ZeroDivisor) => "division".into(),
        };
        println!(
            "{output} {events} {}{}{} {} {}",
            base.fallback.get().is_some() as u8,
            helds.fallback.get().is_some() as u8,
            fallback.get().is_some() as u8,
            map[&[1; 20]].ratio.to_bits(),
            map.get(&[4; 20]).map_or(u64::MAX, |v| v.ratio.to_bits())
        );
    }
}
