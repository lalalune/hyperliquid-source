use std::io::{self, BufRead};
use std::sync::OnceLock;
use weights::amount::*;

fn single<'a, T>(rows: &'a [AddressRow<T>], fallback: &'a OnceLock<T>) -> AmountIndex<'a, T> {
    AmountIndex {
        index: AddressIndex {
            rows,
            buckets: &[],
            controls: &[],
        },
        seeds: [0; 2],
        fallback,
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let [start, held, x, y, value, tag, div, off, mult, k] =
            std::array::from_fn(|_| f.next().unwrap());
        let key = [17; 20];
        let mut cell = BaseFallback::default();
        cell.start = start as i64;
        cell.entries.rows = AmountStore::Ring(
            [
                (1, [1 | (3 << 32), 7, 2, 0, 0, 0, 0, 0]),
                (k, [tag | (div << 32), off, mult, 0, 0, 0, 0, 0]),
            ]
            .into(),
        );
        let mut balance = HeldFallback::default();
        balance.balances = AmountStore::Ring([(0, [held, 0, 0])].into());
        let mut third = ThirdValue::default();
        third.store = AmountStore::Ring([(0, [0, 0, 0, x])].into());
        let mut factor = [0; 22];
        factor[15] = y;
        let (a, b, c) = (OnceLock::new(), OnceLock::new(), OnceLock::new());
        let first = [AddressRow {
            value: cell,
            cached_hash: 0,
            key,
        }];
        let second = [AddressRow {
            value: balance,
            cached_hash: 0,
            key,
        }];
        let amounts = IndexedAmounts {
            base: single(&first, &a),
            held: single(&second, &b),
            third: ThirdAmounts {
                addresses: &ThirdIndex::Ring([(key, third)].into()),
                factors: &AmountStore::Tree([(0, factor)].into()),
                fallback: &c,
            },
        };
        let mut parameters = [[0; 12]; 3];
        parameters[1][4] = 5;
        parameters[2][4] = value;
        let mut events = String::from("-");
        let result = amounts.amount_with_parameters(key, &parameters, |site| {
            events.push(match site {
                IndexedOverflow::Base(BaseOverflow::Row) => 'R',
                IndexedOverflow::Base(BaseOverflow::Signed) => 'S',
                IndexedOverflow::Base(BaseOverflow::Unsigned) => 'U',
                IndexedOverflow::Amount(AmountOverflow::UnsignedSum) => 'H',
                IndexedOverflow::Amount(AmountOverflow::SignedTotal) => 'T',
            })
        });
        let output = match result {
            Ok(v) => v.to_string(),
            Err(BaseStop::Bounds { index, .. }) => format!("bounds{index}"),
            Err(BaseStop::InvalidProduct) => "unwrap".into(),
            Err(BaseStop::ZeroDivisor) => "division".into(),
        };
        println!(
            "{output} {events} {}{}{}",
            a.get().is_some() as u8,
            b.get().is_some() as u8,
            c.get().is_some() as u8
        );
    }
}
