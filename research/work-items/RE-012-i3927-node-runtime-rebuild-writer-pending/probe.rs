#[path = "../../../src/node-runtime/src/writer_pending.rs"]
mod writer_pending;
use std::io::{self, BufRead};
use writer_pending::{Cleanup, Entry, Failure};
struct Trace {
    events: Vec<String>,
    fault: u64,
    second: u64,
    base: u64,
}
impl Cleanup for Trace {
    fn free(&mut self, pointer: u64, bytes: u64) {
        self.events.push(format!("F:{pointer}:{bytes}"));
    }
    fn branch(&mut self, address: u64) -> Result<(), u64> {
        self.events.push(format!("B:{address}"));
        let i = address.wrapping_sub(self.base) / 296;
        if i == self.fault {
            Err(100 + i)
        } else {
            Ok(())
        }
    }
    fn entry(&mut self, address: u64) -> Result<(), u64> {
        self.events.push(format!("E:{address}"));
        let i = address.wrapping_sub(self.base) / 296;
        if i == self.second {
            Err(200 + i)
        } else {
            Ok(())
        }
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let values: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let entries: Vec<Entry> = values[4..]
            .iter()
            .enumerate()
            .map(|(i, &capacity)| Entry {
                chunk_capacity: capacity,
                chunk_pointer: 0x200000000 + 4096 * i as u64,
            })
            .collect();
        let mut trace = Trace {
            events: vec![],
            fault: values[2],
            second: values[3],
            base: values[1],
        };
        let outcome = match writer_pending::release(values[0], values[1], &entries, &mut trace) {
            Ok(()) => 0,
            Err(Failure::Unwind(x)) => x,
            Err(Failure::Abort) => 999,
        };
        println!(
            "{} {outcome}",
            if trace.events.is_empty() {
                "-".into()
            } else {
                trace.events.join(",")
            }
        );
    }
}
