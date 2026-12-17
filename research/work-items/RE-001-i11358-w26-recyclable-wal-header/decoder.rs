// Independently authored; MIT. One buffered, uncompressed physical WAL frame.
use std::io::{self, BufRead};
fn crc32c(bytes: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in bytes {
        c ^= b as u32;
        for _ in 0..8 { c = (c >> 1) ^ (0x82f63b78 & 0u32.wrapping_sub(c & 1)); }
    }
    !c
}
fn decode(b: &[u8], expected_log: u64) -> (u32, usize, &[u8]) {
    let short = || (if b.is_empty() {10} else {12}, b.len(), &b[0..0]);
    if b.len() < 7 { return short(); }
    let kind = b[6];
    let len = u16::from_le_bytes([b[4], b[5]]) as usize;
    let header = if (5..=8).contains(&kind) {
        if b.len() < 11 { return short(); }
        let log = u32::from_le_bytes(b[7..11].try_into().unwrap());
        // Native compares zero-extended fixed32 with the full expected u64.
        if u64::from(log) != expected_log { return (13, 0, &b[0..0]); }
        11
    } else { 7 };
    if header + len > b.len() { return (14, b.len(), &b[0..0]); }
    if kind == 0 && len == 0 { return (11, b.len(), &b[0..0]); }
    let stored = u32::from_le_bytes(b[..4].try_into().unwrap());
    if stored.wrapping_sub(0xa282ead8).rotate_left(15) != crc32c(&b[6..header+len]) {
        return (15, b.len(), &b[0..0]);
    }
    (kind as u32, header + len, &b[header..header+len])
}
fn main() {
    assert_eq!(crc32c(b"123456789"), 0xe3069283);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap(); let mut words = line.split_whitespace();
        let log = words.next().unwrap().parse().unwrap();
        let hex = words.next().unwrap();
        let b: Vec<u8> = if hex == "-" { vec![] } else {
            hex.as_bytes().chunks_exact(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect()
        };
        let (code, used, payload) = decode(&b, log);
        let out: String = payload.iter().map(|b| format!("{b:02x}")).collect();
        println!("{code} {used} {}", if out.is_empty() { "-" } else { &out });
    }
}
