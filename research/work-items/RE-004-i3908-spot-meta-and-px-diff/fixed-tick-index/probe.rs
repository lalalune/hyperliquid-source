use node115_assets::{MetaError, Token, meta::FixedTickIndex};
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
        match table.contains(token) {
            Ok(value) => println!("{}", u8::from(value)),
            Err(MetaError::TickEntryOutOfBounds { index, len }) => println!("bounds {index} {len}"),
            Err(MetaError::InvalidTickTable) => println!("invalid"),
            Err(e) => panic!("{e:?}"),
        }
    }
}
