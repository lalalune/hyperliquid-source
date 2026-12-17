use std::io::{self, BufRead};
use weights::{BaseLedger, Movement};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|x| x.parse::<i64>().unwrap());
        let [credit, present, start, delta] = std::array::from_fn(|_| f.next().unwrap());
        let mut ledger = BaseLedger::default();
        let key = [3; 20];
        if present != 0 {
            ledger.rows.entry(key).or_default().start = start;
        }
        let movement = if credit != 0 {
            Movement::Credit
        } else {
            Movement::Debit
        };
        let mut reports = 0;
        ledger.apply(movement(key, delta as u64), || reports += 1);
        println!(
            "{} {} {}",
            ledger.rows[&key].start,
            reports,
            ledger.members.contains(&key) as u8
        );
    }
}
