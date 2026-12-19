//! Replays research/work-items/RE-011-i3918-corewriter-user-gate/hashed.tsv and hashes.tsv (node #115 0x46dc450,
//! 0x4717440, 0x45927a0 and 0x3ed26e0 run as real code) against `evm::core_writer_gate::{sip13, UserStateIndex}`.
use evm::core_writer_gate::{sip13, UserStateIndex};
use std::hash::{DefaultHasher, Hasher};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../research/work-items/RE-011-i3918-corewriter-user-gate/");

fn rows(name: &str) -> Vec<Vec<String>> {
    let text = std::fs::read_to_string(format!("{DIR}{name}")).unwrap();
    text.lines().skip(1).map(|l| l.split('\t').map(str::to_owned).collect()).collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn key(s: &str) -> [u8; 20] {
    hex(s).try_into().unwrap()
}

#[test]
fn hasher_matches_0x4717440() {
    let mut std_checked = 0;
    for f in rows("hashes.tsv") {
        let (k0, k1) = (u64::from_str_radix(&f[0], 16).unwrap(), u64::from_str_radix(&f[1], 16).unwrap());
        let want = u64::from_str_radix(&f[3], 16).unwrap();
        assert_eq!(sip13(k0, k1, &key(&f[2])), want, "{f:?}");
        if (k0, k1) == (0, 0) {
            // std's DefaultHasher::new() is SipHash-1-3 with zero keys: #115 hashes the user with one bare write.
            let mut h = DefaultHasher::new();
            h.write(&key(&f[2]));
            assert_eq!(h.finish(), want, "{f:?}");
            std_checked += 1;
        }
    }
    assert_eq!(std_checked, 6);
}

#[test]
fn every_interpreted_lookup_matches() {
    let (mut checked, mut found) = (0, 0);
    for f in rows("hashed.tsv") {
        let mask: usize = f[3].parse().unwrap();
        let mut slots = vec![0usize; mask + 1];
        for pair in f[5].split(',').filter(|s| !s.is_empty()) {
            let (s, i) = pair.split_once(':').unwrap();
            slots[s.parse::<usize>().unwrap()] = i.parse().unwrap();
        }
        let index = UserStateIndex {
            k0: u64::from_str_radix(&f[1], 16).unwrap(),
            k1: u64::from_str_radix(&f[2], 16).unwrap(),
            ctrl: hex(&f[4]),
            slots,
            keys: f[6].split(',').map(key).collect(),
        };
        let got = index.find(&key(&f[7]));
        assert_eq!(index.contains(&key(&f[7])), f[8] == "true", "{}", f[0]);
        let probe = got.map_or("none".to_owned(), |i| i.to_string());
        assert_eq!(probe, f[9], "{}", f[0]);
        checked += 1;
        found += got.is_some() as usize;
    }
    assert_eq!((checked, found), (380, 304));
}
