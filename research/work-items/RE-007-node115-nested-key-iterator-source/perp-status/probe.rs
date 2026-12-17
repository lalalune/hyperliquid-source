use node115_oracle_nested_keys::{dispatch::Taken, native_filter::Value, perpetual::*};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let a: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let row = if a[0] == 0 {
            Taken::Filtered(Value {
                prefix: a[4..6].try_into().unwrap(),
                selection: a[6],
                suffix: a[7..15].try_into().unwrap(),
            })
        } else {
            Taken::Live(a[4..].try_into().unwrap())
        };
        let assets: Vec<_> = (0..a[1])
            .map(|i| Asset {
                name: ["A", "XYZ", ""][i as usize],
                size_decimals: a[3] as u8,
            })
            .collect();
        let status = Market {
            id: a[2],
            assets: &assets,
        }
        .build(&row);
        match status {
            Err(e) => println!("{e:?}"),
            Ok(s) => {
                let mut out = vec![];
                out.extend(u64::from(s.price.is_some()).to_le_bytes());
                if let Some(p) = s.price {
                    out.extend(p.to_le_bytes());
                }
                if let Some((p, t)) = s.trigger {
                    out.extend(p.to_le_bytes());
                    out.push(t)
                } else {
                    out.push(2)
                }
                for x in s.sizes.into_iter().chain([s.scaled]) {
                    out.extend(x.to_le_bytes())
                }
                out.extend(s.minutes.to_le_bytes());
                out.extend(s.word.to_le_bytes());
                out.extend(s.tail);
                out.extend(s.flags);
                print!("{} ", s.symbol);
                for x in out {
                    print!("{x:02x}")
                }
                println!();
            }
        }
    }
}
