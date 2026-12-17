use evm::{precompiles::dispatch_read_precompile as route, ReadPrecompileOutput::*};
use std::collections::BTreeSet;

fn main() {
    let raw = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let keys: BTreeSet<[u8; 20]> = raw
        .chunks_exact(32)
        .map(|r| r[..20].try_into().unwrap())
        .collect();
    assert_eq!(keys.len(), 21);
    let empty = BTreeSet::new();
    let height = 0x8070605040302010;
    let mut word = vec![0; 24];
    word.extend([0x80, 0x70, 0x60, 0x50, 0x40, 0x30, 0x20, 0x10]);
    let mut count = 0;
    for suffix in 0..=u16::MAX {
        let mut key = [0; 20];
        key[18..].copy_from_slice(&suffix.to_be_bytes());
        let hit = keys.contains(&key);
        for blocked in [false, true] {
            let got = route(
                &key,
                if blocked { &keys } else { &empty },
                &[7, 9],
                2122,
                height,
                |id, bytes, gas| {
                    assert!(hit && !blocked && id == suffix && bytes == [7, 9] && gas == 2122);
                    UnexpectedError("forwarded".into())
                },
            );
            let expected = if !hit {
                None
            } else if blocked {
                Some(OutOfGas)
            } else if key == raw[320..340] {
                Some(Ok {
                    gas_used: 2122,
                    bytes: word.clone(),
                })
            } else {
                Some(UnexpectedError("forwarded".into()))
            };
            assert_eq!(got, expected);
            count += 1;
        }
    }
    println!("suffix and disabled cases {count}");
    for mut key in keys.iter().copied() {
        for i in 0..144 {
            key[i / 8] ^= 1 << (i % 8);
            assert_eq!(
                route(&key, &keys, &[], 0, 0, |_, _, _| unreachable!()),
                None
            );
            key[i / 8] ^= 1 << (i % 8);
        }
    }
    println!("prefix bit mutations rejected {}", 144 * keys.len());
    let block = raw[320..340].try_into().unwrap();
    let mut gas_cases = 0;
    for n in 0..=2001 {
        let input = vec![0xaa; n];
        let cost = 2056 + 33 * n as u64;
        for gas in [cost - 1057, cost - 1056, cost - 1, cost, u64::MAX] {
            let expected = if n <= 2000 && gas >= cost {
                Ok {
                    gas_used: cost,
                    bytes: word.clone(),
                }
            } else {
                OutOfGas
            };
            assert_eq!(
                route(
                    &block,
                    &empty,
                    &input,
                    gas,
                    height,
                    |_, _, _| unreachable!()
                ),
                Some(expected)
            );
            gas_cases += 1;
        }
    }
    println!("block callback gas cases {gas_cases}");
}
