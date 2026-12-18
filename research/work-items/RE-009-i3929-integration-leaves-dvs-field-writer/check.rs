// MIT. Callback recorder; it does not pretend to encode target Time.
mod writer;
use writer::*;
use std::io::{self, BufRead};
struct Recorder { events: Vec<String>, fail: usize }
impl Recorder {
    fn event(&mut self, s: String) -> Result<(), WriteError> {
        self.events.push(s);
        if self.events.len() == self.fail { Err(WriteError(0x1122334455667788, 0x8877665544332211)) } else { Ok(()) }
    }
}
impl Sink for Recorder {
    fn header(&mut self, map: bool, n: u32) -> Result<(), WriteError> { self.event(format!("{}:{n}", if map {"map"} else {"array"})) }
    fn key(&mut self, k: &'static str) -> Result<(), WriteError> { self.event(format!("key:{k}")) }
    fn unsigned(&mut self, n: u64) -> Result<(), WriteError> { self.event(format!("uint:{n}")) }
    fn time(&mut self, name: &'static str, b: &[u8]) -> Result<(), Error> {
        let hex: String = b.iter().map(|v| format!("{v:02x}")).collect();
        self.event(format!("time:{name}:{hex}")).map_err(|_| Error::Time([0x8000000000000002, 0x123456789abcdef0, 0xfedcba9876543210]))
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap(); let words: Vec<_> = line.split_whitespace().collect();
        let mode = words[0].parse().unwrap(); let fail = words[1].parse().unwrap();
        let mut value = [0;32];
        for (i, x) in value.iter_mut().enumerate() { *x = u8::from_str_radix(&words[2][2*i..2*i+2],16).unwrap(); }
        let mut out = Recorder { events: Vec::new(), fail };
        let result = serialize(&value, mode, &mut out);
        let status = match result { Ok(()) => "ok".to_string(), Err(Error::InvalidValueWrite(WriteError(a,b))) => format!("write:{a:016x}:{b:016x}"), Err(Error::Time(a)) => format!("timeerr:{:016x}:{:016x}:{:016x}",a[0],a[1],a[2]) };
        println!("{}|{}",out.events.join(","),status);
    }
}
