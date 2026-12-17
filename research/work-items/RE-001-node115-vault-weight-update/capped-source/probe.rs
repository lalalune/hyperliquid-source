use std::io::{self, BufRead};
use weights::amount::*;

fn words(t: BaseTotals) -> String {
    format!(
        "{} {} {} {}",
        t.total as u64, t.reserve, t.magnitude, t.adjusted_start as u64
    )
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let [tree, cap, start, n] = std::array::from_fn(|_| f.next().unwrap());
        let parameters: Vec<[u64; 12]> = f
            .by_ref()
            .take(n as usize)
            .map(|x| {
                let mut p = [0; 12];
                p[4] = x;
                p
            })
            .collect();
        let mut cell = BaseFallback::default();
        cell.start = start as i64;
        let entries = std::iter::from_fn(|| {
            let k = f.next()?;
            let [tag, d, o, m] = std::array::from_fn(|_| f.next().unwrap());
            Some((k, [tag | (d << 32), o, m, 0, 0, 0, 0, 0]))
        });
        cell.entries.rows = if tree == 1 {
            AmountStore::Tree(entries.collect())
        } else {
            AmountStore::Ring(entries.collect())
        };
        let mut events = String::from("-");
        let result = cell.source_rows(&parameters, cap as u8, |e| {
            events.push(match e {
                BaseOverflow::Row => 'R',
                BaseOverflow::Signed => 'S',
                BaseOverflow::Unsigned => 'U',
            })
        });
        let output = match result {
            Ok(t) => format!("ok {}", words(t)),
            Err(BaseStop::Bounds { index, partial }) => {
                format!("bounds {index} {}", words(partial))
            }
            Err(BaseStop::InvalidProduct) => "unwrap".into(),
            Err(BaseStop::ZeroDivisor) => "division".into(),
        };
        println!("{output} {events}");
    }
}
