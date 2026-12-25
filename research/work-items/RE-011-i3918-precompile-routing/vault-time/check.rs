use std::io::{self, BufRead};
#[path = "../../../../src/evm/src/address_reads/vault_time.rs"]
mod vault_time;
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let date = words.next().unwrap().parse().unwrap();
        let seconds = words.next().unwrap().parse().unwrap();
        let nanos = words.next().unwrap().parse().unwrap();
        println!("{}", vault_time::vault_millis(date, seconds, nanos));
    }
}
