use alloy_primitives::{Address, Bytes, Log, B256};
use alloy_rlp::Encodable;

#[no_mangle]
#[inline(never)]
pub fn sum_logs(logs: &[Log]) -> usize {
    logs.iter().map(Encodable::length).sum()
}

fn main() {
    let mut logs = Vec::new();
    for count in 0..=4 {
        for n in [
            0, 1, 2, 31, 32, 33, 34, 54, 55, 56, 57, 127, 128, 232, 233, 254, 255, 256, 257, 65535,
            65536,
        ] {
            for first in [0, 127, 128, 255] {
                let log = Log::new(
                    Address::ZERO,
                    vec![B256::ZERO; count],
                    Bytes::from(vec![first; n]),
                )
                .unwrap();
                let mut out = Vec::new();
                log.encode(&mut out);
                assert_eq!(log.length(), out.len());
                println!("{count} {n} {first} {}", out.len());
                logs.push(log);
            }
        }
    }
    println!("total {}", sum_logs(&logs));
}
