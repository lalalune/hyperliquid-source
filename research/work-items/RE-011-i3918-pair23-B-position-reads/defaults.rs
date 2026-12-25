//! Independent synthetic snapshot checks for #3918. Run only on the source-built evm crate.
use evm::{
    precompiles::{dispatch_snapshot_read, SnapshotRead as S},
    read_precompile_address, ReadPrecompileOutput as O,
};
const B: u64 = 1 << 37;
const ROW: usize = 0x200 + 2 * 0x510;
const INFO: usize = 0x1800 + 7 * 32;
const USER: usize = 0x1c00;
const TABLES: usize = 0x2000;
const TIERS: usize = 0x3000;
const LEAF: usize = 0x3500;
const TREE: u64 = 1 << 63;

fn put(m: &mut [u8], off: usize, n: u64) {
    m[off..off + 8].copy_from_slice(&n.to_le_bytes());
}

fn fixture(table: u32, isolated: u8, user: usize) -> Vec<u8> {
    let mut m = vec![0; 0x4000];
    for (off, n) in [
        (0x38, B + 0x80),
        (8, B + 0x100),
        (0x108, B + 0x200),
        (0x110, 3),
        (ROW + 8, B + 0x1800),
        (ROW + 16, 8),
        (ROW + 0x50, 2),
        (ROW + 0x68, B + USER as u64),
        (ROW + 0x70, u64::from(user != 0)),
        (USER + 8, 8),
    ] {
        put(&mut m, off, n);
    }
    // 0: no users, 1: singleton non-match, 2: matching user with empty positions.
    if user == 2 {
        m[USER + 0x80..USER + 0x94].fill(0x52);
    }
    m[INFO + 0x18..INFO + 0x1c].copy_from_slice(&table.to_le_bytes());
    m[INFO + 0x1c] = isolated;
    m
}

// Keys are in increasing logical order. Distinct predecessor/successor values
// and nonzero padding prevent a mistaken 64-bit table comparison from passing.
fn custom(m: &mut [u8], id: u32, tree: bool, form: u8, value: u8) -> usize {
    let map = ROW + 0x30;
    put(m, map + 8, B + TABLES as u64);
    let row = if tree {
        put(m, map, TREE);
        m[TABLES + 0x2f6] = 3;
        for (i, key) in [id - 1, id, id + 1].into_iter().enumerate() {
            let pos = TABLES + 0x2c8 + 4 * i;
            m[pos..pos + 4].copy_from_slice(&key.to_le_bytes());
        }
        TABLES + 64
    } else {
        put(m, map, 4);
        put(m, map + 16, 3);
        put(m, map + 24, 3);
        for (index, key) in [(3, id - 1), (0, id), (1, id + 1)] {
            put(m, TABLES + 72 * index, u64::from(key) | (0xaabbccdd << 32));
        }
        TABLES + 8
    };
    let tiers = row + 0x18;
    match form {
        0 => put(m, tiers + 8, 8), // empty deque
        1 => put(m, tiers, TREE),  // empty tree
        2 => {
            put(m, tiers, 4);
            put(m, tiers + 8, B + TIERS as u64);
            put(m, tiers + 16, 3);
            put(m, tiers + 24, 2);
            put(m, TIERS, 100);
            m[TIERS + 32] = 13;
            put(m, TIERS + 3 * 40 + 32, 0xabcdef00 | u64::from(value));
        }
        3 | 4 => {
            put(m, tiers, TREE);
            put(m, tiers + 8, B + TIERS as u64);
            let first = if form == 4 {
                put(m, tiers + 16, 1);
                m[TIERS + 0x1c2] = 1;
                m[TIERS + 24] = 13;
                put(m, TIERS + 0x1c8, B + LEAF as u64);
                LEAF
            } else {
                TIERS
            };
            m[first + 0x1c2] = 5;
            put(m, first + 24, 0xabcdef00 | u64::from(value));
        }
        _ => unreachable!(),
    }
    tiers
}

fn run(m: &[u8], suffix: u16, len: usize, gas: u64) -> S {
    let mut input = vec![0; len];
    input[12..32].fill(0x52);
    input[60..64].copy_from_slice(&20_007u32.to_be_bytes());
    input[64..].fill(0xff);
    dispatch_snapshot_read(
        m,
        B,
        B,
        &read_precompile_address(suffix),
        &input,
        gas,
        |_, _, _| Some(O::Error("provider".into())),
    )
}

#[derive(Default)]
struct Report {
    total: usize,
    mismatch: usize,
    provider: usize,
}

impl Report {
    fn check(&mut self, m: &[u8], levy: u8, tag: u8) {
        for suffix in [0x800, 0x813] {
            for (len, cost) in [(64, 8392), (67, 8491)] {
                let mut bytes = vec![0; 160];
                bytes[127] = levy;
                bytes[159] = tag;
                for gas in [cost - 1, cost, u64::MAX] {
                    let got = run(m, suffix, len, gas);
                    let want = if gas < cost {
                        O::OutOfGas
                    } else {
                        O::Ok {
                            gas_used: cost,
                            bytes: bytes.clone(),
                        }
                    };
                    self.total += 1;
                    self.mismatch += usize::from(got != S::Output(want));
                    self.provider +=
                        usize::from(matches!(&got, S::Output(O::Error(s)) if s=="provider"));
                }
            }
        }
    }
}

fn main() {
    let trace = include_str!("audit.log");
    let builtin: Vec<u8> = trace
        .lines()
        .find_map(|s| s.strip_prefix("builtin projection ["))
        .unwrap()
        .trim_end_matches(']')
        .split(", ")
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(builtin.len(), 50);
    let mut base = Report::default();
    let mut extra = Report::default();
    for isolated in [0, 1] {
        for user in 0..3 {
            for (id, &lev) in builtin.iter().enumerate() {
                base.check(&fixture(id as u32, isolated, user), lev, isolated);
            }
            for id in [50, 0x8000_0001] {
                for tree in [false, true] {
                    for (form, raw, expected) in [
                        (0, 0, 3),
                        (1, 0, 3),
                        (2, 1, 1),
                        (2, 21, 20),
                        (3, 20, 20),
                        (3, 255, 20),
                        (4, 19, 19),
                        (4, 21, 20),
                    ] {
                        let mut m = fixture(id, isolated, user);
                        custom(&mut m, id, tree, form, raw);
                        extra.check(&m, expected, isolated);
                    }
                }
            }
        }
    }
    let mut damaged = 0;
    for (off, value) in [
        (ROW + 0x50, 1),
        (ROW + 8, u64::MAX),
        (ROW + 0x38, B - 1),
        (TABLES + 0x2f6, 12),
        (TABLES + 0x2cc, 53),
        (TIERS + 0x1c8, B - 1),
        (LEAF + 0x1c2, 12),
    ] {
        let mut m = fixture(51, 1, 0);
        custom(&mut m, 51, true, 4, 19);
        put(&mut m, off, value);
        for suffix in [0x800, 0x813] {
            damaged += usize::from(run(&m, suffix, 64, 8392) == S::Unavailable);
        }
    }
    for (name, r) in [("builtin", &base), ("custom", &extra)] {
        println!(
            "{name} cases={} mismatches={} provider={}",
            r.total, r.mismatch, r.provider
        );
    }
    println!("inconsistent captures refused={damaged}/14");
    std::process::exit(i32::from(
        base.mismatch + extra.mismatch != 0 || damaged != 14,
    ));
}
