//! Independent lookup indices from the existing interpreted address fixtures.
//! Adapt only the map layout and put the selected row number in the unsigned
//! second ABI word of a one-position user. No node execution.
use evm::{
    precompiles::{dispatch_snapshot_read, SnapshotRead},
    read_precompile_address, ReadPrecompileOutput,
};

const BASE: u64 = 1 << 36;
const ROW: usize = 0x400;
const CTRL: usize = 0xc00;
const USERS: usize = 0x1000;
const RECORDS: usize = 0x3000;

fn put(image: &mut [u8], at: usize, value: u64) {
    image[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    let fixtures =
        std::fs::read_to_string("research/work-items/RE-011-i3918-corewriter-user-gate/hashed.tsv")
            .unwrap();
    let (mut hits, mut misses) = (0, 0);
    for line in fixtures.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let keys: Vec<_> = f[6].split(',').map(hex).collect();
        let mut m = vec![0; 0x4000];
        for (at, value) in [
            (8, BASE + 0x100),
            (0x38, BASE + 0x80),
            (0x108, BASE + ROW as u64),
            (0x110, 1),
            (ROW + 8, BASE + 0xa00),
            (ROW + 0x10, 1),
            (ROW + 0x68, BASE + USERS as u64),
            (ROW + 0x70, keys.len() as u64),
            (ROW + 0x78, BASE + CTRL as u64),
            (ROW + 0x80, f[3].parse().unwrap()),
            (ROW + 0x98, u64::from_str_radix(f[1], 16).unwrap()),
            (ROW + 0xa0, u64::from_str_radix(f[2], 16).unwrap()),
        ] {
            put(&mut m, at, value);
        }
        let controls = hex(f[4]);
        m[CTRL..CTRL + controls.len()].copy_from_slice(&controls);
        for pair in f[5].split(',') {
            let (bucket, index) = pair.split_once(':').unwrap();
            put(
                &mut m,
                CTRL - 8 * (bucket.parse::<usize>().unwrap() + 1),
                index.parse().unwrap(),
            );
        }
        for (i, key) in keys.iter().enumerate() {
            let user = USERS + i * 0x98;
            let at = RECORDS + i * 72;
            m[user + 128..user + 148].copy_from_slice(key);
            put(&mut m, user, 1);
            put(&mut m, user + 8, BASE + at as u64);
            put(&mut m, user + 24, 1);
            put(&mut m, at + 8 + 48, (i + 1) as u64);
        }
        let mut input = [0; 64];
        input[12..32].copy_from_slice(&hex(f[7]));
        let mut bytes = vec![0; 160];
        if f[9] == "none" {
            bytes[127] = 3;
            misses += 1;
        } else {
            bytes[63] = 1 + f[9].parse::<u8>().unwrap();
            hits += 1;
        }
        let expected = SnapshotRead::Output(ReadPrecompileOutput::Ok {
            gas_used: 8392,
            bytes,
        });
        for suffix in [0x800, 0x813] {
            let result = dispatch_snapshot_read(
                &m,
                BASE,
                BASE,
                &read_precompile_address(suffix),
                &input,
                8392,
                |_, _, _| panic!("unexpected external provider"),
            );
            assert_eq!(result, expected, "{} {suffix:x}", f[0]);
        }
    }
    println!("index fixtures: {hits} hits and {misses} misses for each of two suffixes");
    assert_eq!((hits, misses), (304, 76));
}
