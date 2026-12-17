extern crate node115_read_precompile_result;
use node115_read_precompile_result::envelope::{write_envelope, EnvelopeWriter, ReadPrecompileResult};
use std::io::{self, BufRead};

struct Writer {
    cap: usize,
    start: usize,
    data: Vec<u8>,
    fail: String,
    grows: Vec<String>,
    calls: Vec<String>,
}
impl EnvelopeWriter for Writer {
    fn remaining(&self) -> usize { self.cap - self.start - self.data.len() }
    fn reserve(&mut self, n: usize) {
        let len = self.start + self.data.len();
        self.grows.push(format!("{len}+{n}"));
        self.cap = (self.cap * 2).max(len + n).max(8);
    }
    fn append_reserved(&mut self, b: &[u8]) {
        assert!(self.remaining() >= b.len());
        self.data.extend_from_slice(b);
    }
    fn write_gas(&mut self, n: u64) -> Result<(), [u64; 2]> {
        self.calls.push(format!("gas@{n:#x}"));
        if self.fail == "gas" { return Err([0x47, 0x4747474747474747]); }
        self.data.extend_from_slice(&[0xc1, b'G']);
        self.data.extend_from_slice(&n.to_le_bytes());
        self.cap = self.cap.max(self.start + self.data.len());
        Ok(())
    }
    fn write_bytes(&mut self, b: &[u8]) -> Result<(), [u64; 3]> {
        assert_eq!(b, b"opaque payload");
        self.calls.push("bytes@0x10".into());
        if self.fail == "bytes" {
            return Err([0x6666000000000001, 0x5353535353535353, 0x5454545454545454]);
        }
        self.data.extend_from_slice(&[0xc1, b'B']);
        self.cap = self.cap.max(self.start + self.data.len());
        Ok(())
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let row: Vec<&str> = line.split('\t').collect();
        let tag: u8 = row[1].parse().unwrap();
        let value = match tag {
            0 => ReadPrecompileResult::Ok { gas_used: 0x0123456789abcdef, bytes: b"opaque payload" },
            1 => ReadPrecompileResult::OutOfGas,
            2 => ReadPrecompileResult::Error,
            3 => ReadPrecompileResult::UnexpectedError,
            _ => panic!("invalid tag"),
        };
        let mut w = Writer { cap: row[3].parse().unwrap(), start: row[4].parse().unwrap(), data: vec![], fail: row[5].into(), grows: vec![], calls: vec![] };
        let result = write_envelope(value, row[2] == "1", &mut w);
        let words = match result {
            Ok(()) => "0x8000000000000004".into(),
            Err(words) => words.iter().map(|x| format!("0x{x:016x}")).collect::<Vec<_>>().join(":"),
        };
        let hex: String = w.data.iter().map(|x| format!("{x:02x}")).collect();
        println!("{}\t{}\t{}\t{}\t{}", hex, if w.grows.is_empty() { "-".into() } else { w.grows.join(";") }, w.start + w.data.len(), words, if w.calls.is_empty() { "-".into() } else { w.calls.join(";") });
    }
}
