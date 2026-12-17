// SPDX-License-Identifier: MIT
// Independently authored from the packet's machine-instruction observations.
use std::io::{self, BufRead};
#[derive(Clone)]
pub struct Part { pub bytes: [u8; 2048], pub first: u64, pub second: u64 }
fn width(n: u64) -> usize { match n { 0..=250 => 0, 251..=65535 => 2, 65536..=4294967295 => 4, _ => 8 } }
fn scalar(out: &mut Vec<u8>, n: u64) {
    let w = width(n);
    if w == 0 { out.push(n as u8); }
    else { out.push(match w { 2 => 251, 4 => 252, _ => 253 }); out.extend_from_slice(&n.to_le_bytes()[..w]); }
}
pub fn encode(parts: &[Part; 3], out: &mut Vec<u8>) {
    for p in parts { scalar(out, p.first); scalar(out, p.second); out.extend_from_slice(&p.bytes); }
}
// Err is a safe representation of the target's diverging overflow call.
// Every completed increment remains visible; the operation is not atomic.
pub fn measure(parts: &[Part; 3], count: &mut u64) -> Result<(), ()> {
    for p in parts {
        for n in [p.first, p.second] {
            *count = count.checked_add(1).ok_or(())?;
            let w = width(n) as u64;
            if w != 0 { *count = count.checked_add(w).ok_or(())?; }
        }
        *count = count.checked_add(2048).ok_or(())?;
    }
    Ok(())
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line.split_whitespace().map(|s| s.parse().unwrap()).collect();
        assert_eq!(v.len(), 8);
        let parts = std::array::from_fn(|i| Part { first: v[2+i*2], second: v[3+i*2],
            bytes: std::array::from_fn(|j| ((i*71+j*17+(v[1] as usize))%256) as u8) });
        let mut count = v[0];
        let ok = measure(&parts, &mut count).is_ok();
        let mut wire = vec![0xa7; v[1] as usize];
        encode(&parts, &mut wire);
        let hex: String = wire.iter().map(|b| format!("{b:02x}")).collect();
        println!("{} {} {}", if ok { "ok" } else { "overflow" }, count, hex);
    }
}
