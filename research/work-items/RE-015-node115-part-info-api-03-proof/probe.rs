use scan::{scan_base_with_overflow, scan_with_overflow, Overflow::*, Row};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [helper, r8, adjustment, held, word, q] = v[..] else {
            panic!()
        };
        let mut events = String::new();
        let mut record = |event| {
            events.push(match event {
                Incoming => 'I',
                Adjustment => 'A',
                RowWord(0) => 'W',
                Held(0) => 'H',
                RowWord(1) => 'w',
                Held(1) => 'h',
                _ => panic!(),
            })
        };
        let Ok(base) = scan_base_with_overflow(helper, r8, adjustment, &mut record) else {
            println!("stop {events}");
            continue;
        };
        let row = Row {
            tag: 0,
            upper: 0,
            lower: 0,
            word_10: word,
            byte_18: 1,
        };
        let rows = [Row { tag: 1, ..row }, row];
        let value = match scan_with_overflow(&rows, base, held, q, 0, record) {
            Err(_) => "negative".into(),
            Ok(None) => "none".into(),
            Ok(Some(x)) => x.to_bits().to_string(),
        };
        println!("{base} {value} {events}");
    }
}
