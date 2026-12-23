use codec::{DisabledState, KeyError, Located};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split(',');
        let mut index = args.next().unwrap().parse().unwrap();
        let old = args.next().unwrap().parse().unwrap();
        let hex = args.next().unwrap();
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let result = DisabledState::read_json_key_at(&input, &mut index, |s| {
            let bad = || {
                Box::new(Located {
                    error: KeyError::String(()),
                    line: old,
                    column: 77,
                })
            };
            let Some(n) = s.iter().position(|&b| b == b'"') else {
                *s = &[];
                return Err(bad());
            };
            let text = &s[..n];
            *s = &s[n + 1..];
            std::str::from_utf8(text).map_err(|_| bad())
        });
        let (row, col) = result.err().map_or((0, 0), |e| (e.line, e.column));
        println!("{index} {row} {col}");
    }
}
