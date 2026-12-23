// Abstract outcomes for one market or spot index. Multi-row membership
// is supplied by the registered hashbrown implementation.
use std::io::{self, BufRead};
fn member(kind: u8, collection: char, calls: &mut String) -> bool {
    match kind {
        b'0' => false,
        b'1' | b'2' => kind == b'2',
        b'3' | b'4' => {
            calls.push('H');
            calls.push(collection);
            kind == b'4'
        }
        _ => unreachable!(),
    }
}
fn main() {
    for case in io::stdin().lock().lines() {
        let case = case.unwrap();
        let (spot, markets) = case.as_bytes().split_last().unwrap();
        let mut calls = String::new();
        if !markets.iter().any(|&m| member(m, 'M', &mut calls))
            && !member(*spot, 'S', &mut calls) {
            calls.push('A');
        }
        if !markets.is_empty() { calls.push('C'); }
        println!("{calls}");
    }
}
