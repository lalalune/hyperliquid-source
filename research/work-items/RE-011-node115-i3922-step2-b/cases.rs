// SPDX-License-Identifier: MIT
use super::*;
use lock::Tracking;
use parking_lot::RwLock;
use sampler::Token;
use std::{mem::{size_of, offset_of}, sync::atomic::AtomicU64, time::Instant};

#[test]
fn layout_and_sender() {
    assert_eq!(size_of::<Token>(), 0x158);
    assert_eq!(offset_of!(Token, contract), 0x12c);
    assert_eq!(offset_of!(Meta, native), 0x80);
    assert_eq!(offset_of!(Meta, tokens), 0xa8);
    assert_eq!(offset_of!(State, meta), 0x450);
    assert_eq!(offset_of!(Lock<State>, inner), 0x6a8);
    assert_eq!(offset_of!(Lock<State>, enabled), 0xb20);
    let key = std::array::from_fn(|i| i as u8 + 1);
    let mut outputs = String::new();
    for line in include_str!("input.txt").lines() {
        let mut parts = line.split(',');
        let mut rows = parts.next().unwrap();
        let native: i64 = parts.next().unwrap().parse().unwrap();
        let mode: u8 = parts.next().unwrap().parse().unwrap();
        let mut tokens = Vec::new();
        while !rows.is_empty() {
            let mut address = key;
            let contract = match rows.as_bytes()[0] {
                b'+' => Some(key),
                b'-' => None,
                _ => {
                    let i = usize::from_str_radix(&rows[..2], 16).unwrap();
                    rows = &rows[1..];
                    address[i] ^= 1;
                    Some(address)
                }
            };
            rows = &rows[1..];
            tokens.push(Token {head: [0; 0x12c], contract, tail: [0; 23]});
        }
        let meta = Box::new(Meta {
            head: [0; 16], native: native.try_into().ok(), more: [0; 3], tokens,
        });
        let state = State {head: [0; 138], meta, tail: [0; 3]};
        let lock = Lock {
            prefix: [0; 5],
            tracking: (mode != 0).then(|| Tracking {
                samples: [0; 30],
                writer: AtomicU64::new(u64::from(mode == 2)),
                origin: Instant::now(),
            }),
            rest: [0; 174], sample: true, inner: RwLock::new(state), enabled: mode == 2,
        };
        let site = Site {fln: "system_txs_by_block", line: 627};
        let value = lookup(&(0, false), &lock, &key, &site);
        assert_eq!(value, lookup(&(0, true), &lock, &key, &site));
        assert!(lock.inner.try_write().is_some());
        use std::fmt::Write;
        for byte in value {
            write!(&mut outputs, "{byte:02x}").unwrap();
        }
        outputs.push('\n');
    }
    println!("\nSENDERS\n{outputs}END");
}
