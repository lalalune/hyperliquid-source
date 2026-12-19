//! Replays the node #115 interpretations of the deposit filter `0x42100c0`
//! (research/work-items/RE-011-i3918-evm-deposit-log-filter/cases.tsv) against `evm::deposit_filter`.
use evm::deposit_filter::{deposit_record, token_system_address, DepositRecord};
use evm::journal::Log;
use std::collections::BTreeMap;

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

const CONTEXT: [u8; 32] = {
    let mut c = [0; 32];
    let mut i = 0;
    while i < 32 {
        c[i] = 0x40 + i as u8;
        i += 1;
    }
    c
};

#[test]
fn every_interpreted_case_matches() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-011-i3918-evm-deposit-log-filter/cases.tsv"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut rows = 0;
    let mut some = 0;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let (emitter, hype, tokens, topics, data, name) = (f[0], f[1], f[2], f[3], f[4], f[5]);
        let log = Log {
            address: fixed(emitter),
            topics: if topics == "-" { vec![] } else { topics.split(',').map(fixed).collect() },
            data: hex(data),
        };
        let map: BTreeMap<[u8; 20], (u64, i8)> = if tokens == "-" {
            BTreeMap::new()
        } else {
            tokens
                .split(';')
                .map(|e| {
                    let p: Vec<&str> = e.split(':').collect();
                    (fixed(p[0]), (p[1].parse().unwrap(), p[2].parse().unwrap()))
                })
                .collect()
        };
        let hype = if hype == "-" { None } else { Some(hype.parse().unwrap()) };
        let got = deposit_record(&log, |a| map.get(a).copied(), hype, &CONTEXT);
        let want = match f[6] {
            "none" => None,
            "some" => Some(DepositRecord {
                token: f[7].parse().unwrap(),
                amount: f[8].parse().unwrap(),
                user: fixed(f[9]),
                context: fixed(f[10]),
            }),
            other => panic!("{name}: outcome {other}"),
        };
        assert_eq!(got, want, "{name}");
        rows += 1;
        some += usize::from(want.is_some());
    }
    assert_eq!((rows, some), (135, 72));
}

#[test]
fn system_address_layout() {
    assert_eq!(
        token_system_address(0x0102030405060708),
        [0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
    );
}
