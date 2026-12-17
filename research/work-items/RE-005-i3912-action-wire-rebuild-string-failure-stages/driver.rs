use std::io::{self, BufRead};
#[path = "../../../src/node115-twap-action-wire/string_failure_stages.rs"]
mod recovered;
use recovered::{StringSink, write_string};
struct Sink {
    cap: u64,
    len: u64,
    fail: usize,
    calls: usize,
    events: Vec<String>,
}
impl StringSink for Sink {
    fn capacity(&self) -> u64 {
        self.cap
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn try_grow(&mut self, c: u64) -> bool {
        self.calls += 1;
        self.events.push(format!("G{c}"));
        if self.calls == self.fail || c > i64::MAX as u64 {
            return false;
        }
        self.cap = c;
        true
    }
    fn header(&mut self, b: &[u8]) {
        assert!(b.len() as u64 <= self.cap - self.len);
        self.events.push(format!(
            "H{}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        ));
        self.len += b.len() as u64;
    }
    fn body(&mut self, n: u64) {
        assert!(n <= self.cap - self.len);
        self.events.push(format!("B{n}"));
        self.len += n;
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut sink = Sink {
            cap: v[2],
            len: v[1],
            fail: v[3] as usize,
            calls: 0,
            events: Vec::new(),
        };
        let r = write_string(&mut sink, v[0]);
        println!(
            "{} {} {} {} {}",
            r.0,
            r.1,
            sink.cap,
            sink.len,
            sink.events.join(",")
        );
    }
}
