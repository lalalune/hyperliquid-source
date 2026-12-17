// SPDX-License-Identifier: MIT
// Independently authored semantic model, not a target ABI/codegen replica.
use std::io::{self, BufRead};
#[derive(Clone)]
pub struct Record { pub first: u64, pub second: u64, pub bytes: [u8; 2048] }
fn tail_width(n: u64) -> usize {
    if n < 251 { 0 } else if n <= u16::MAX as u64 { 2 }
    else if n <= u32::MAX as u64 { 4 } else { 8 }
}
fn append_word(out: &mut Vec<u8>, n: u64) {
    let width = tail_width(n);
    if width == 0 { out.push(n as u8); }
    else {
        out.push(match width { 2 => 251, 4 => 252, _ => 253 });
        out.extend_from_slice(&n.to_le_bytes()[..width]);
    }
}
pub fn append_fixed(out: &mut Vec<u8>, records: &[Record; 3]) {
    for r in records {
        append_word(out, r.first);
        append_word(out, r.second);
        out.extend_from_slice(&r.bytes);
    }
}
// Result is a harness adapter for the target's nonreturning overflow call.
// Preserve each completed write to the size counter, including marker charge.
pub fn measure_fixed(count: &mut u64, records: &[Record; 3]) -> Result<(), ()> {
    for r in records {
        for word in [r.first, r.second] {
            *count = count.checked_add(1).ok_or(())?;
            let width = tail_width(word);
            if width != 0 { *count = count.checked_add(width as u64).ok_or(())?; }
        }
        *count = count.checked_add(2048).ok_or(())?;
    }
    Ok(())
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mode = fields.next().unwrap();
        let initial: u64 = fields.next().unwrap().parse().unwrap();
        let words: Vec<u64> = fields.map(|v| v.parse().unwrap()).collect();
        assert_eq!(words.len(), 6);
        let records = std::array::from_fn(|i| Record {
            first: words[2*i], second: words[2*i+1],
            bytes: std::array::from_fn(|j| ((j*17 + i*71 + j/256) & 255) as u8),
        });
        if mode == "s" {
            let mut count = initial;
            let result = measure_fixed(&mut count, &records);
            println!("{} {}", if result.is_ok() { "ok" } else { "overflow" }, count);
        } else {
            assert_eq!(mode, "w");
            let mut out = vec![0xa7; initial as usize];
            append_fixed(&mut out, &records);
            print!("ok {} ", out.len());
            for byte in out { print!("{byte:02x}"); }
            println!();
        }
    }
}
