#![forbid(unsafe_code)]
use exchange::bole_reserve::ReserveRecord;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        assert_eq!(line.len(), 0x160);
        let record = ReserveRecord(std::array::from_fn(|i| {
            u8::from_str_radix(&line[2 * i..2 * i + 2], 16).unwrap()
        }));
        let bps = record.yearly_borrow_rate_bps();
        let bits = record.yearly_borrow_rate_f64().to_bits();
        let state = record.state();
        assert_eq!(bps, state.yearly_borrow_rate_bps());
        assert_eq!(bits, state.yearly_borrow_rate_f64().to_bits());
        println!("{bps} {bits}");
    }
}
