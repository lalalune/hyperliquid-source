// MIT. Abstract outcomes at the first external or dynamic-cleanup boundary.
use std::io::{self, BufRead};

fn route(outer: u64, word: u64, field: u64) -> &'static str {
    if outer == 3 {
        match word {
            38..=48 | 50 => return "return",
            51.. => return "outer_dynamic",
            _ => {}
        }
    }
    match word {
        22 if field != 0 => "callback",
        23 if field as i64 > 0 => "release",
        37.. => "inner_dynamic",
        _ => "return",
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        println!("{}", route(fields[0], fields[1], fields[2]));
    }
}
