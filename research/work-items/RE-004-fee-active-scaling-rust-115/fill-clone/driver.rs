use node115_fee_active_scaling::clone_fill_rows;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut side = [0; 176];
        for at in [96, 104, 112] {
            side[at..at + 8].copy_from_slice(&w.next().unwrap().to_le_bytes());
        }
        let dst = w.next().unwrap();
        match clone_fill_rows(
            &side,
            |n| {
                print!("A{n} ");
                dst
            },
            |d, s, n| print!("C{d},{s},{n} "),
        ) {
            Err(e) => println!("E{},{}", e.alignment, e.bytes),
            Ok(None) => println!("N"),
            Ok(Some(h)) => println!("H{},{}", h.length, h.address),
        }
    }
}
