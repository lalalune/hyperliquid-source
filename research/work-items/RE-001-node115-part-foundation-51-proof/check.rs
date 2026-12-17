use elapsed::{ElapsedEntry, Selection};
use node115_packed_date_difference::Words;
use std::io::{self, BufRead};

fn main() {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(v.len(), 19);
        let words = |i: usize| Words {
            date_word: v[i] as u32,
            seconds_word: v[i + 1] as u32,
            nanos_word: v[i + 2] as u32,
        };
        let mut entry = ElapsedEntry {
            threshold: f64::from_bits(v[6]),
            first: words(0),
            latest: Words {
                date_word: u32::MAX,
                seconds_word: u32::MAX,
                nanos_word: u32::MAX,
            },
        };
        let selection = Selection {
            tag: v[7] as u8,
            id: v[8],
            mode: v[9] as u8,
            flags: v[10] as u8,
            limit_input: v[11] as i64,
        };
        let result = entry.record(words(3), selection);
        assert_eq!(result.unwrap_or(255) as u64, v[12], "case {count}");
        assert_eq!(entry.first, words(13));
        assert_eq!(entry.latest, words(16));
        count += 1;
    }
    println!("Rust return + both timestamp triples matched: {count}");
}
