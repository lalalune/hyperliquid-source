#[path = "../../../src/node115-peer-queue/cancel.rs"]
#[allow(dead_code)]
mod cancel;
#[path = "../../../src/node115-peer-queue/cancel_connect.rs"]
mod cancel_connect;
use cancel_connect::{Effect, State};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut s = State {
            suspended: v[0] as u8,
            stage: v[1] as u8,
            socket_stage: v[2] as u8,
            socket_kind: v[3] as u8,
            saved_error: v[4],
            raw_descriptor: v[5] as u32,
            registered_descriptor: v[6] as u32,
            socket_owned: 171,
            connect_owned: 205,
        };
        let mut trace = String::new();
        let r = s.cancel(|e, fd| {
            let role = match e {
                Effect::SavedError { offset: 0x70 } => 'P',
                Effect::SavedError { offset: 0x68 } => 'E',
                Effect::SavedError { .. } => unreachable!(),
                Effect::Deregister => {
                    if v[8] <= u32::MAX as u64 {
                        *fd = v[8] as u32;
                    }
                    'D'
                }
                Effect::Close(n) => {
                    trace.push_str(&format!("C{n},"));
                    return Ok(());
                }
                Effect::Release => 'R',
            };
            trace.push(role);
            if v[7] & (1 << (role as u32 % 32)) != 0 {
                Err(role as u64)
            } else {
                Ok(())
            }
        });
        let outcome = match r {
            Ok(()) => 0,
            Err(cancel::Failure::Unwind(t)) => t,
            Err(cancel::Failure::Abort) => 999,
        };
        println!(
            "{} {} {} {} {}",
            if trace.is_empty() { "-" } else { &trace },
            s.registered_descriptor,
            s.socket_owned,
            s.connect_owned,
            outcome
        );
    }
}
