// Input and output words use decimal integers. No code is loaded from the target.
#[path = "../../../src/action-dispatch/src/vault/netting/position.rs"]
mod position;
use position::{Change, Position, Report, Stop};
use std::io::{stdin, BufRead};

fn main() {
    for line in stdin().lock().lines() {
        let line = line.unwrap();
        let a = line
            .split_whitespace()
            .map(|s| s.parse::<i128>().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(a.len(), 14);
        let mut p = Position {
            mode: a[0] as u32,
            divisor: a[1] as u32,
            accumulator: a[2] as i64,
            size: a[3] as i64,
            word18: a[4] as u64,
            word20: a[5] as u64,
            word28: a[6] as u64,
            word30: a[7] as u64,
            word38: a[8] as u64,
        };
        let change = Change {
            price: a[9] as u64,
            delta: a[10] as i64,
            balance: a[11] as i64,
            floor: a[12] as i64,
            cap: a[13] as u64,
        };
        let mut events = Vec::new();
        let status = match p.update(change, &mut events) {
            Ok(value) => format!("ok {value}"),
            Err(Stop::Rejected) => "err -".to_string(),
            Err(Stop::ZeroDivisor) => "fault -".to_string(),
            Err(Stop::FeeOutOfRange) => "panic -".to_string(),
        };
        print!(
            "{status} {} {} {} {} {} {} {} {} {}",
            p.mode,
            p.divisor,
            p.accumulator,
            p.size,
            p.word18,
            p.word20,
            p.word28,
            p.word30,
            p.word38
        );
        for event in events {
            let location = match event {
                Report::SizeDelta => 0x648ba08,
                Report::Size => 0x648b9d8,
                Report::Accumulator => 0x648b9c0,
                Report::Notional => 0x648ba50,
            };
            print!(" {location}");
        }
        println!();
    }
}
