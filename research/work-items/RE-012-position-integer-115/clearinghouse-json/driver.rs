use std::io::{self, BufRead, Write};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let values = std::array::from_fn(|_| f64::from_bits(words.next().unwrap()));
        let milliseconds = words.next().unwrap();
        let rows = words
            .map(|i| grouped::Grouped {
                candidate: None,
                response: direct::Response {
                    asset: asset::Asset {
                        decimals: 0,
                        name: Box::new([]),
                    },
                    range: i as u8,
                    numbers: numeric::Numeric {
                        entry_price: None,
                        tag: 0,
                        divisor: 1,
                        values: [0.; 9],
                    },
                },
            })
            .collect::<Vec<_>>();
        let r = account_response::Response {
            values,
            milliseconds,
            positions: response_batch::Batch {
                capacity: rows.len() + 3,
                rows,
            },
        };
        let mut data = Vec::new();
        clearinghouse_json::write_body(&mut data, &r, |w, g| {
            write!(w, "{{\"probe\":{}}}", g.response.range)
        })
        .unwrap();
        println!("{}", String::from_utf8(data).unwrap());
        if !r.positions.rows.is_empty() {
            let mut calls = 0;
            assert!(clearinghouse_json::write_body(&mut io::sink(), &r, |_, _| {
                calls += 1;
                Err(io::ErrorKind::Interrupted.into())
            })
            .is_err());
            assert_eq!(calls, 1);
        }
    }
}
