#[path = "../../../src/node115-peer-queue/cancel.rs"]
#[allow(dead_code)]
mod cancel;
#[path = "../../../src/node115-peer-queue/cancel_send.rs"]
mod cancel_send;
use cancel::Failure;
use cancel_send::{Effect, State};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut s = State {
            outer: v[0] as u8,
            middle: v[1] as u8,
            inner: v[2] as u8,
            timer: v[3] as u8,
            driver: v[4] as u8,
            references: v[5],
            first_capacity: v[6],
            second_capacity: v[7],
            timer_owned: 171,
            first_pointer: 0x11111111,
            second_pointer: 0x22222222,
        };
        let mut trace = String::new();
        let result = s.cancel(|e| {
            let c = match e {
                Effect::Driver(0) => 'A',
                Effect::Driver(_) => 'D',
                Effect::Timer => 'T',
                Effect::Free { pointer, capacity } => {
                    if pointer == 0x11111111 {
                        assert_eq!(capacity, v[6]);
                        'F'
                    } else {
                        assert_eq!((pointer, capacity), (0x22222222, v[7]));
                        'G'
                    }
                }
            };
            trace.push(c);
            if v[8] & (1 << (c as u8 % 32)) != 0 {
                Err(c as u64)
            } else {
                Ok(())
            }
        });
        let outcome = match result {
            Ok(()) => 0,
            Err(Failure::Unwind(x)) => x,
            Err(Failure::Abort) => 999,
        };
        println!(
            "{} {} {} {}",
            if trace.is_empty() { "-" } else { &trace },
            s.references,
            s.timer_owned,
            outcome
        );
    }
}
