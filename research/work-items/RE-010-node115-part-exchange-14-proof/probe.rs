use node115_symbol_prefix::resolve_unqualified;
use std::io::{self, BufRead};

#[no_mangle]
pub fn probe(input: &[u8], row: Option<(u64, [u64; 2])>) -> (Option<u64>, Option<u64>) {
    let mut query = None;
    let result = resolve_unqualified(input, |key| {
        query = Some(key);
        row.filter(|r| r.0 == key).map(|r| r.1)
    });
    (query, result)
}

fn show(n: Option<u64>) -> String {
    n.map_or_else(|| "-".into(), |id| id.to_string())
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (hex, fields) = line.split_once(':').unwrap();
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut words = fields.split_whitespace().map(|n| n.parse().unwrap());
        let row = words
            .next()
            .map(|k| (k, [words.next().unwrap(), words.next().unwrap()]));
        let (key, result) = probe(&input, row);
        println!("{} {}", show(key), show(result));
    }
}
