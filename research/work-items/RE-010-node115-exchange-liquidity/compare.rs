#![forbid(unsafe_code)]
use exchange::bole_reserve::ReserveRecord;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let mut next = || words.next().unwrap().parse::<u64>().unwrap();
        let mut reserve = ReserveRecord([0; 0xb0]);
        for off in [0x40, 0x58, 0x60, 0x78] {
            reserve.0[off..off + 8].copy_from_slice(&next().to_le_bytes());
        }
        let mut cash = ReserveRecord([0; 0xb0]);
        cash.0[0x18..0x20].copy_from_slice(&next().to_le_bytes());
        let candidate = next();
        let borrow = next() != 0;
        let enabled = next() != 0;
        let rate = next();
        let limit = enabled.then_some((&reserve, rate));
        let result = cash.cap_outflow_wei(candidate, borrow, limit);
        if enabled {
            assert_eq!(
                reserve.max_delta_wei_for_target_utilization(borrow, rate),
                reserve.state().max_delta_wei_for_target_utilization(borrow, rate)
            );
        }
        match result {
            Err(err) => println!("E{}", err as u8),
            Ok(amount) => println!("{amount}"),
        }
    }
}
