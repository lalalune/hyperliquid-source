use dispatch::{select_path, RefillPath::*};
use std::{
    cell::RefCell,
    io::{self, BufRead, Write},
};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let words: Vec<u64> = line
            .split_whitespace()
            .map(|w| w.parse().unwrap())
            .collect();
        assert_eq!(words.len(), 8);
        let events = RefCell::new(String::new());
        let mut loads = words[..4].iter();
        let mut misses = words[4..].iter();
        let path = select_path(
            || {
                events.borrow_mut().push('L');
                *loads.next().unwrap()
            },
            || {
                events.borrow_mut().push('D');
                *misses.next().unwrap()
            },
        );
        let destination = match path {
            Bit15 => 0x5bbb630,
            Bit14 => 0x5bbb030,
            Bit10 => 0x5bb9a60,
            Bit9 => 0x5bba120,
            Fallback => 0x5bba86e,
        };
        writeln!(out, "{destination:x} {}", events.into_inner()).unwrap();
    }
}
