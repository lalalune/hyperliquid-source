// Independently authored reconstruction. SPDX-License-Identifier: MIT
use std::io::{self, BufRead};
#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError { Sequence, Time }
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Pair { pub sequence: u64, pub time: u64 }

fn take_u64(input: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for (i, &byte) in input.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte < 128 {
            *input = &input[i + 1..];
            return Some(value);
        }
    }
    None
}

#[no_mangle]
#[inline(never)]
pub fn decode_pair(pair: &mut Pair, input: &mut &[u8]) -> Result<(), DecodeError> {
    pair.sequence = take_u64(input).ok_or(DecodeError::Sequence)?;
    pair.time = take_u64(input).ok_or(DecodeError::Time)?;
    Ok(())
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<u8> = if line == "-" { vec![] } else {
            line.as_bytes().chunks_exact(2).map(|x|
                u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap()).collect()
        };
        let mut input = bytes.as_slice();
        let mut pair = Pair { sequence: 0x1122334455667788, time: 0x8877665544332211 };
        let status = match decode_pair(&mut pair, &mut input) {
            Ok(()) => 0, Err(DecodeError::Sequence) => 1, Err(DecodeError::Time) => 2
        };
        println!("{} {} {} {}", status, bytes.len() - input.len(), pair.sequence, pair.time);
    }
}
