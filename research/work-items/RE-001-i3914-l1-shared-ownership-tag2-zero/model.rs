// MIT. Independent bounded caller model; helpers are explicit inputs.
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let x: Vec<u64> = line.split_whitespace().map(|s| s.parse().unwrap()).collect();
        let (mode, index, lookup_tag, payload, rate, gate_tag, scaled, len, kind, magic) =
            (x[0],x[1],x[2],x[3],x[4],x[5],x[6],x[7],x[8],x[9]);
        let mut calls = 0;
        let mut value = 0;
        let mut outcome = "return";
        if mode == 1 {
            calls |= 1;
            let amount = if lookup_tag & 1 != 0 { payload } else { 0 };
            if index == 0 {
                value = amount / 100;
            } else {
                calls |= 2;
                if rate != 0 {
                    calls |= 4;
                    value = if gate_tag & 1 != 0 { scaled } else { 0 };
                    if index != 1 && index >= len {
                        outcome = "bounds"; calls |= 8;
                    } else if index == 1 || (kind == 4 && magic == 1) {
                        if (value as i64) < 0 { outcome = "negative"; calls |= 16; }
                    } else {
                        value = value.min(10_000_000_000_000_000);
                    }
                }
            }
        }
        if outcome != "return" { value = 0; }
        println!("{outcome} {value} {calls}");
    }
}
