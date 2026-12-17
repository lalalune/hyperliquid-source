use node115_assets::{meta::FixedTickIndex, *};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|w| w.parse::<u64>().unwrap());
        let mut next = || words.next().unwrap();
        let seeds = [next(), next()];
        let token = Token(next());
        let rows = (0..next())
            .map(|_| [token.0, next(), token.0])
            .collect::<Vec<_>>();
        let buckets = (0..next()).map(|_| next() as usize).collect::<Vec<_>>();
        let controls = words.map(|w| w as u8).collect::<Vec<_>>();
        let table = FixedTickIndex {
            entries: &rows,
            buckets: &buckets,
            controls: &controls,
            seeds,
        };
        let base = token.0 as usize % 3;
        let meta = SpotMeta::new(
            vec![
                SpotPairMeta {
                    base: Token(base as u64),
                    quote: Token(3),
                },
                SpotPairMeta {
                    base: token,
                    quote: Token(3),
                },
            ],
            vec![
                SpotTokenMeta {
                    sz_decimals: 2,
                    wei_decimals: 8
                };
                4
            ],
        );
        let pair = SpotAsset(1);
        for (p, diff, up) in [
            (1, 0., false),
            (1000, 0., true),
            (99999, 0.125, false),
            (100001, -0.5, true),
            (1234567890123, 0.25, true),
            (u64::MAX, 0., true),
        ] {
            let divisor = meta.indexed_price_divisor(pair, Px(p), &table);
            let price = meta.indexed_relative_price(pair, Px(p), diff, up, &table);
            match (divisor, price) {
                (Ok(d), Ok(v)) => println!("{d} {}", v.raw()),
                (Err(a), Err(b)) if a == b => match a {
                    MetaError::TickEntryOutOfBounds { index, len } => {
                        println!("bounds {index} {len}")
                    }
                    MetaError::InvalidTickTable => println!("invalid"),
                    MetaError::SpotTokenOutOfBounds { token, .. } => println!("token {token}"),
                    _ => panic!("{a:?}"),
                },
                other => panic!("{other:?}"),
            }
        }
    }
}
