// SPDX-License-Identifier: MIT
//! Replays the node #115 register_referrer 0x3c193d0 vectors interpreted by
//! research/work-items/RE-004-i3913-register-referrer-emulation/verify.py
//! (target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
//! through `apply`, comparing the status and both maps after every case.
use node115_referral_code::*;
use std::collections::BTreeMap;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-004-i3913-register-referrer-emulation/vectors.tsv"
);

fn address(s: &str) -> Address {
    let bytes = hex(s);
    bytes.try_into().expect("20-byte address")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn code(s: &str) -> String {
    let text = s.strip_prefix('x').expect("code field starts with x");
    String::from_utf8(hex(text)).expect("UTF-8 code")
}

fn list(s: &str) -> Vec<Vec<&str>> {
    if s == "-" {
        return Vec::new();
    }
    s.split(';').map(|row| row.split('/').collect()).collect()
}

fn referrers(s: &str) -> BTreeMap<Address, Referrer> {
    list(s)
        .into_iter()
        .map(|v| {
            (
                address(v[0]),
                Referrer {
                    code: code(v[1]),
                    history: BTreeMap::new(),
                    remaining: v[2].parse().unwrap(),
                    bucket: v[3].parse().unwrap(),
                    configured_quota: v[4].parse().unwrap(),
                },
            )
        })
        .collect()
}

fn codes(s: &str) -> BTreeMap<String, Address> {
    list(s)
        .into_iter()
        .map(|v| (code(v[0]), address(v[1])))
        .collect()
}

fn status(hex_status: &str) -> Status {
    match u16::from_str_radix(hex_status, 16).unwrap() {
        0x1a2 => Status::Accepted,
        0xa9 => Status::InsufficientVolume,
        0xa4 => Status::CodeTooLong,
        0xa8 => Status::AlreadyRegistered,
        0xa7 => Status::CodeTaken,
        other => panic!("unexpected status {other:#x}"),
    }
}

#[test]
fn interpreted_target_vectors_replay() {
    let mut cases = 0;
    let mut by_status = BTreeMap::new();
    for line in VECTORS.lines().filter(|l| l.starts_with("case\t")) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 12, "{line}");
        let (label, mode_byte, user) = (f[1], f[2].parse::<u8>().unwrap(), address(f[3]));
        let mut state = State {
            volume_rows: BTreeMap::new(),
            referrers: referrers(f[7]),
            codes: codes(f[8]),
        };
        if f[6] != "-" {
            let rows = if f[6].is_empty() {
                BTreeMap::new()
            } else {
                f[6].split(',')
                    .enumerate()
                    .map(|(i, v)| (100 + i as u64, v.parse::<u64>().unwrap()))
                    .collect()
            };
            state.volume_rows.insert(user, rows);
        }
        let mode = if mode_byte == 0 {
            Mode::Register
        } else {
            Mode::Modify
        };
        let got = apply(&mut state, user, &code(f[4]), f[5].parse().unwrap(), mode);
        assert_eq!(got, status(f[9]), "{label}: status");
        assert_eq!(state.referrers, referrers(f[10]), "{label}: referrers");
        assert_eq!(state.codes, codes(f[11]), "{label}: code index");
        *by_status.entry(f[9].to_string()).or_insert(0) += 1;
        cases += 1;
    }
    assert_eq!(cases, 213);
    for s in ["1a2", "a4", "a7", "a8", "a9"] {
        assert!(by_status.contains_key(s), "status {s} is exercised");
    }
}
