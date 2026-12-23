#![allow(dead_code)]
#[path = "reference.rs"]
mod reference;
#[path = "role_cache.rs"]
mod role_cache;
use reference::*;
use role_cache::{RoleCache, RoleRecord};
use std::num::NonZeroUsize;

fn key(index: u8) -> Address {
    let mut key = [0x7b; 20];
    key[19] = index;
    Address(key)
}

fn encode(r: Record) -> RoleRecord {
    let mut bytes = [0; 41];
    bytes[..8].copy_from_slice(&r.count.to_le_bytes());
    for (dst, v) in bytes[8..20].chunks_exact_mut(4).zip(r.clock) {
        dst.copy_from_slice(&v.to_le_bytes());
    }
    bytes[20] = r.tag as u8;
    bytes[21..].copy_from_slice(&r.payload);
    bytes
}

fn main() {
    let mut errors = 0;
    let mut actions = 0;
    for size in 1..=4 {
        let cap = NonZeroUsize::new(size).unwrap();
        for trace in 0..8usize.pow(5) {
            let cache = RoleCache::new(cap);
            let mut model = Cache::new(cap);
            for step in 0..5 {
                let op = (trace >> (3 * step)) as u8 & 7;
                let k = key(op & 3);
                let (got, want) = if op < 4 {
                    (cache.peek(k.0), peek(&model, &k))
                } else {
                    let value = Record {
                        count: u64::MAX - step as u64,
                        clock: [0x14, 3600 + op as u32, trace as u32],
                        tag: [Tag::A, Tag::B, Tag::C, Tag::D, Tag::E][step],
                        payload: [op + 8 * step as u8; 20],
                    };
                    (cache.put(k.0, encode(value)), put(&mut model, k, value))
                };
                actions += 1;
                errors += usize::from(got != want.map(encode));
                for i in 0..4 {
                    let k = key(i);
                    errors += usize::from(cache.peek(k.0) != peek(&model, &k).map(encode));
                }
            }
        }
    }
    println!(
        "{actions} operations, {} snapshot probes, {errors} differences",
        actions * 4
    );
    assert_eq!(errors, 0);
}
