use std::collections::BTreeMap;
use std::io::{self, BufRead};
use vaults::split::availability::*;
use vaults::weight_update::{amount::*, BaseLedger};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let key = std::array::from_fn(|_| f.next().unwrap() as u8);
        let (present, value) = (f.next().unwrap(), f.next().unwrap());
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
        let mut ledger = BaseLedger::default();
        ledger.rows.insert(key, cell);
        let mut reserves = BTreeMap::new();
        if present != 0 {
            reserves.insert(key, value);
        }
        let source = Availability {
            cap: cap as u8,
            reserves: &reserves,
        };
        let result = source.read(&ledger, &parameters, key, |e| {
            events.push(match e {
                Diagnostic::Difference => 'D',
                Diagnostic::Position(e) => match e {
                    BaseOverflow::Row => 'R',
                    BaseOverflow::Signed => 'S',
                    BaseOverflow::Unsigned => 'U',
                },
            })
        });
        let output = match result {
            Ok(t) => t.to_string(),
            Err(Stop::RequirementOutOfRange) => "range".into(),
            Err(Stop::Position(BaseStop::Bounds { .. })) => "bounds".into(),
            Err(Stop::Position(BaseStop::InvalidProduct)) => "unwrap".into(),
            Err(Stop::Position(BaseStop::ZeroDivisor)) => "division".into(),
        };
        println!("{output} {events}");
    }
}
