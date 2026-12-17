#[path = "../../../src/node115-peer-queue/cancel.rs"]
mod cancel;
use cancel::{Effect, Failure, State};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let mut s = State {
            tag: v[0] as u8,
            suspended: v[1] as u8,
            nested: v[2] as u8,
            driver: v[3] as u8,
            references: v[4],
            capacity: v[5],
            pointer: 0x12345678,
            stream_owned: 171,
            body_owned: 205,
        };
        let mut trace = String::new();
        let result = s.cancel(|e| {
            let c = match e {
                Effect::Connect => 'C',
                Effect::Send => 'S',
                Effect::Header => 'H',
                Effect::Body => 'B',
                Effect::Free { pointer, capacity } => {
                    assert_eq!((pointer, capacity), (0x12345678, v[5]));
                    'F'
                }
                Effect::Stream => 'X',
                Effect::Driver(0) => 'A',
                Effect::Driver(_) => 'D',
                Effect::Timer => 'T',
            };
            trace.push(c);
            if v[6] & (1 << (c as u8 % 32)) != 0 {
                Err(c as u64)
            } else {
                Ok(())
            }
        });
        let outcome = match result {
            Ok(()) => 0,
            Err(Failure::Abort) => 999,
            Err(Failure::Unwind(x)) => x,
        };
        println!(
            "{} {} {} {} {}",
            if trace.is_empty() { "-" } else { &trace },
            s.references,
            s.stream_owned,
            s.body_owned,
            outcome
        );
    }
}
