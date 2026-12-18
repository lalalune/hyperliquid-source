// SPDX-License-Identifier: MIT
use std::io::{self, BufRead};

pub enum Query<'a> {
    Other([u8; 112]),
    Question { tag: u64, number: u64, name: &'a [u8], description: &'a [u8] },
}
#[derive(Debug, PartialEq)]
pub enum Owned {
    Other([u8; 112]),
    Absent,
    Question { tag: u64, number: u64, name: Vec<u8>, description: Vec<u8> },
}
// Allocation failure injection is a test boundary, not a recovered allocator.
#[inline(never)]
#[no_mangle]
pub fn convert(query: Query<'_>, fail_at: usize) -> Result<Owned, usize> {
    match query {
        Query::Other(bytes) => Ok(Owned::Other(bytes)),
        Query::Question { tag, number, name, description } => {
            if tag > 1 { return Ok(Owned::Absent); }
            let mut calls = 0;
            let mut clone = |s: &[u8]| {
                if !s.is_empty() {
                    calls += 1;
                    if calls == fail_at { return Err(s.len()); }
                }
                Ok(s.to_vec())
            };
            let name = clone(name)?;
            let description = clone(description)?;
            Ok(Owned::Question { tag, number, name, description })
        }
    }
}
fn hex(s: &[u8]) -> String { s.iter().map(|b| format!("{b:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { return vec![]; }
    assert_eq!(s.len()%2,0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
}
fn word(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset+8].copy_from_slice(&value.to_le_bytes());
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap(); let p: Vec<_> = line.split_whitespace().collect();
        let outer: u16 = p[0].parse().unwrap(); let tag: u64 = p[1].parse().unwrap();
        let number: u64 = p[2].parse().unwrap(); let fail: usize = p[3].parse().unwrap();
        let name = unhex(p[4]); let desc = unhex(p[5]);
        let mut raw = [0u8;112];
        for (i,b) in raw.iter_mut().enumerate() { *b = (i as u8).wrapping_mul(37).wrapping_add(number as u8); }
        raw[..2].copy_from_slice(&outer.to_le_bytes());
        let query = if outer != 418 { Query::Other(raw) } else { Query::Question {tag,number,name:&name,description:&desc} };
        match convert(query,fail) {
            Err(size) => println!("oom:1:{size}"),
            Ok(result) => {
                let mut out = [0xa5u8;112]; let mut strings = Vec::new(); let mut alloc = 0;
                match result {
                    Owned::Other(bytes) => out=bytes,
                    Owned::Absent => { out[..2].copy_from_slice(&418u16.to_le_bytes()); word(&mut out,8,2); }
                    Owned::Question {tag,number,name,description} => {
                        out[..2].copy_from_slice(&418u16.to_le_bytes()); word(&mut out,8,tag); word(&mut out,16,number);
                        for (offset,s) in [(24,name),(48,description)] {
                            let ptr = if s.is_empty() { 1 } else { alloc+=1; 0x100000+(alloc-1)*0x10000 };
                            word(&mut out,offset,s.len() as u64); word(&mut out,offset+8,ptr); word(&mut out,offset+16,s.len() as u64);
                            strings.push(hex(&s));
                        }
                    }
                }
                println!("{}|{}",hex(&out),strings.join("|"));
            }
        }
    }
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn owns_and_preserves() {
        let mut source=b"hello".to_vec();
        let got=convert(Query::Question{tag:1,number:u64::MAX,name:&source,description:b""},0).unwrap();
        source.fill(0);
        assert_eq!(got,Owned::Question{tag:1,number:u64::MAX,name:b"hello".to_vec(),description:vec![]});
    }
    #[test] fn absent_does_not_allocate() {
        assert_eq!(convert(Query::Question{tag:2,number:9,name:b"a",description:b"b"},1),Ok(Owned::Absent));
    }
    #[test] fn allocation_order() {
        assert_eq!(convert(Query::Question{tag:0,number:0,name:b"abc",description:b"de"},2),Err(2));
        assert_eq!(convert(Query::Question{tag:0,number:0,name:b"",description:b"de"},1),Err(2));
    }
}
