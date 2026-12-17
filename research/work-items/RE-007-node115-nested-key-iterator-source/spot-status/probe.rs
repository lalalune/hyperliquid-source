use node115_oracle_nested_keys::{dispatch::Taken, native_filter::Value, spot::*};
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
                prefix: a[9..11].try_into().unwrap(),
                selection: a[11],
                suffix: a[12..20].try_into().unwrap(),
            })
        } else {
            Taken::Live(a[9..].try_into().unwrap())
        };
        let pairs: Vec<_> = (0..a[1])
            .map(|_| Pair {
                base: a[2],
                quote: a[3],
            })
            .collect();
        let tokens: Vec<_> = (0..a[4])
            .map(|i| Token {
                size_decimals: if i == 0 { a[5] as u8 } else { 7 },
                wei_decimals: if i == 1 { a[6] as u8 } else { 9 },
            })
            .collect();
        let status = Tables {
            pairs: &pairs,
            tokens: &tokens,
        }
        .build(&row, |base| {
            assert_eq!(base, a[2]);
            match a[7] {
                0 => Some(Side::First(a[8])),
                1 => Some(Side::Second(a[8])),
                _ => None,
            }
        });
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
