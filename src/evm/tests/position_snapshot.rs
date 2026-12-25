use evm::{
    precompiles::{dispatch_snapshot_read, SnapshotRead as S},
    read_precompile_address, ReadPrecompileOutput as R,
};
const B: u64 = 1 << 36;
const ROW: usize = 0x910;
const USER: usize = 0x1200;
const ROOT: usize = 0x1400;
const LEAF: usize = 0x1800;
fn put(m: &mut [u8], at: usize, v: u64) {
    m[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn fixture() -> Vec<u8> {
    let mut m = vec![0; 0x2000];
    for (i, v) in [
        (0x38, B + 0x80),
        (8, B + 0x100),
        (0x108, B + 0x400),
        (0x110, 2),
        (ROW + 16, 100),
        (ROW + 0x68, B + USER as u64),
        (ROW + 0x70, 1),
        (USER, 1 << 63),
        (USER + 8, B + ROOT as u64),
        (USER + 16, 1),
        (ROOT + 0x2c8, 10010),
        (ROOT + 0x328, B + LEAF as u64),
        (ROOT + 0x330, B + LEAF as u64),
        (LEAF + 0x2c8, 10001),
        (LEAF + 0x2d0, 10015),
    ] {
        put(&mut m, i, v)
    }
    m[ROOT + 0x322] = 1;
    m[LEAF + 0x322] = 2;
    m[USER + 128..USER + 148].copy_from_slice(&(1..=20).collect::<Vec<_>>());
    m
}
fn run(m: &[u8], suffix: u16, id: u32, gas: u64) -> S {
    let mut input = [0; 65];
    for i in 1..=20 {
        input[11 + i] = i as u8;
    }
    input[60..64].copy_from_slice(&id.to_be_bytes());
    dispatch_snapshot_read(
        m,
        B,
        B,
        &read_precompile_address(suffix),
        &input,
        gas,
        |_, _, _| Some(R::Error("provider".into())),
    )
}
fn provider() -> S {
    S::Output(R::Error("provider".into()))
}
const COST: u64 = 8425;
fn record(m: &mut [u8], at: usize, tag: u8) {
    m[at..at + 64].fill(0x55);
    m[at] = tag;
    m[at + 4..at + 8].copy_from_slice(&0x89abcdefu32.to_le_bytes());
    put(m, at + 8, (-2i64) as u64);
    put(m, at + 16, 1 << 63);
    put(m, at + 48, u64::MAX);
}
// Stores at 0x38e149c..1528 and 0x38e45ce..465a, including the
// zero third word selected by 0x38bedde for the untagged case.
fn expected(tag: u8) -> S {
    let words = [
        "ffffffffffffffffffffffffffffffffffffffffffffffff8000000000000000",
        "000000000000000000000000000000000000000000000000ffffffffffffffff",
        if tag == 1 {
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
        } else {
            "0000000000000000000000000000000000000000000000000000000000000000"
        },
        "0000000000000000000000000000000000000000000000000000000089abcdef",
        if tag == 1 {
            "0000000000000000000000000000000000000000000000000000000000000001"
        } else {
            "0000000000000000000000000000000000000000000000000000000000000000"
        },
    ]
    .concat();
    let bytes = (0..160)
        .map(|i| u8::from_str_radix(&words[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    S::Output(R::Ok {
        gas_used: COST,
        bytes,
    })
}
#[test]
fn tree_position_words_and_gas() {
    for suffix in [0x800, 0x813] {
        for (id, at) in [(10001, LEAF), (10010, ROOT), (10015, LEAF + 64)] {
            for tag in [0, 1] {
                let mut m = fixture();
                record(&mut m, at, tag);
                assert_eq!(run(&m, suffix, id, COST), expected(tag));
                assert_eq!(run(&m, suffix, id, COST - 1), S::Output(R::OutOfGas));
                assert_eq!(run(&m, suffix, id, u64::MAX), expected(tag));
            }
        }
    }
}
#[test]
fn tree_misses_and_corruption() {
    let mut m = fixture();
    assert_eq!(run(&m, 0x800, 10002, COST), provider());
    for i in 0..20 {
        m[USER + 128 + i] ^= 1;
        assert_eq!(run(&m, 0x800, 10001, COST), provider());
        m[USER + 128 + i] ^= 1;
    }
    for count in [0, 2] {
        put(&mut m, ROW + 0x70, count);
        assert_eq!(run(&m, 0x813, 10001, COST), provider());
    }
    put(&mut m, ROW + 0x70, 1);
    for ptr in [0, B - 1, u64::MAX, B + ROOT as u64] {
        put(&mut m, ROOT + 0x328, ptr);
        // A repeated node is a leaf at the final depth and misses.
        assert_eq!(
            run(&m, 0x800, 10001, COST),
            if ptr == B + ROOT as u64 {
                provider()
            } else {
                S::Unavailable
            }
        );
    }
    m[ROOT + 0x322] = 12;
    assert_eq!(run(&m, 0x800, 10010, COST), S::Unavailable);
}

// The non-tree alternative at 0x4205283 calls 0x455cb20. Each slot
// holds an unsigned key followed by the same 64-byte record as the tree.
fn ring(capacity: usize, head: usize, len: usize) -> Vec<u8> {
    let mut m = fixture();
    put(&mut m, USER, capacity as u64);
    put(&mut m, USER + 8, B + ROOT as u64);
    put(&mut m, USER + 16, head as u64);
    put(&mut m, USER + 24, len as u64);
    m[ROOT..].fill(0xfe);
    for i in 0..len {
        let at = ROOT + ((head + i) % capacity) * 72;
        put(&mut m, at, 10001 + i as u64 * 2);
        record(&mut m, at + 8, (i & 1) as u8);
        put(&mut m, at + 8 + 48, i as u64);
    }
    m
}

fn ring_hit(i: usize) -> S {
    let S::Output(R::Ok {
        gas_used,
        mut bytes,
    }) = expected((i & 1) as u8)
    else {
        unreachable!()
    };
    bytes[56..64].copy_from_slice(&(i as u64).to_be_bytes());
    S::Output(R::Ok { gas_used, bytes })
}

#[test]
fn ring_all_splits_and_gaps() {
    // Independent logical order oracle. Gaps include the key immediately
    // before the first entry and the key immediately after the last.
    for cap in 1..=12 {
        for head in 0..cap {
            for len in 0..=cap {
                let m = ring(cap, head, len);
                for suffix in [0x800, 0x813] {
                    for i in 0..=len {
                        let key = 10000 + i as u32 * 2;
                        assert_eq!(run(&m, suffix, key, COST), provider());
                        if i < len {
                            assert_eq!(run(&m, suffix, key + 1, COST), ring_hit(i));
                            assert_eq!(run(&m, suffix, key + 1, COST - 1), S::Output(R::OutOfGas));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn ring_selected_bytes_and_malformed_headers() {
    let mut m = ring(4, 3, 3);
    // First key after the split at physical slot zero. Neither the
    // preceding physical slot three nor slot one needs to be present.
    assert_eq!(run(&m[..ROOT + 72], 0x800, 10003, COST), ring_hit(1));
    assert_eq!(run(&m[..ROOT + 71], 0x800, 10003, COST), S::Unavailable);
    assert_eq!(run(&m[..ROOT + 72], 0x813, 10001, COST), S::Unavailable);
    m[ROOT + 8] = 2;
    assert_eq!(run(&m, 0x813, 10003, COST), S::Unavailable);
    for (field, bad) in [
        (0, 0),
        (0, u64::MAX),
        (8, 0),
        (8, B - 1),
        (8, u64::MAX),
        (16, 4),
        (16, u64::MAX),
        (24, 5),
        (24, u64::MAX),
    ] {
        let mut broken = ring(4, 3, 3);
        put(&mut broken, USER + field, bad);
        assert_eq!(run(&broken, 0x800, 10001, COST), S::Unavailable);
        assert_eq!(run(&broken, 0x800, 10001, 3144), S::Output(R::OutOfGas));
    }
    let mut empty = ring(0, 0, 0);
    put(&mut empty, USER + 8, 0);
    assert_eq!(run(&empty, 0x813, 10001, COST), provider());
}

#[test]
fn indexed_position_probe_and_wrapped_record() {
    // 0x4717440 reference in RE-011-i3918-corewriter-user-gate/hashes.tsv
    // for these seeds and the all-ff address is 0x6dcab9a31a56f1db.
    const CTRL: usize = 0x1e00;
    const TAG: u8 = 0x36;
    const SECOND: usize = USER + 0x98;
    let mut m = ring(4, 3, 3);
    put(&mut m, ROW + 0x70, 2);
    put(&mut m, ROW + 0x78, B + CTRL as u64);
    put(&mut m, ROW + 0x80, 31);
    put(&mut m, ROW + 0x98, 0x0123456789abcdef);
    put(&mut m, ROW + 0xa0, 0xfedcba9876543210);
    m.copy_within(USER..USER + 0x98, SECOND);
    m[SECOND + 0x80..SECOND + 0x94].fill(0xff);
    m[USER + 0x80..USER + 0x94].fill(0xff);
    m[USER + 0x93] = 0xfe;
    put(&mut m, USER, u64::MAX); // Must not inspect the near-match's records.
    m[CTRL..CTRL + 48].fill(0xff);
    m[CTRL + 27] = TAG;
    put(&mut m, CTRL - 28 * 8, 0);
    m[CTRL] = TAG;
    m[CTRL + 32] = TAG;
    put(&mut m, CTRL - 8, 1);
    let read = |image: &[u8], suffix| {
        let mut input = [0; 65];
        input[12..32].fill(0xff);
        input[60..64].copy_from_slice(&10003u32.to_be_bytes());
        dispatch_snapshot_read(
            image,
            B,
            B,
            &read_precompile_address(suffix),
            &input,
            COST,
            |_, _, _| Some(R::Error("provider".into())),
        )
    };
    for suffix in [0x800, 0x813] {
        assert_eq!(read(&m, suffix), ring_hit(1));
    }
    for byte in 0..20 {
        m[SECOND + 0x80 + byte] ^= 1;
        assert_eq!(read(&m, 0x800), provider());
        m[SECOND + 0x80 + byte] ^= 1;
    }
    put(&mut m, CTRL - 8, 2);
    assert_eq!(read(&m, 0x800), S::Unavailable);
    // Probe starts at 27. Tombstones advance by 16, an empty lane
    // stops the search, and a missing terminating lane cannot loop.
    m[CTRL..CTRL + 48].fill(0x80);
    m[CTRL + 11] = TAG;
    m[CTRL + 43] = TAG;
    put(&mut m, CTRL - 12 * 8, 1);
    assert_eq!(read(&m, 0x813), ring_hit(1));
    m[CTRL + 28] = 0xff;
    assert_eq!(read(&m, 0x813), provider());
    m[CTRL..CTRL + 48].fill(0x80);
    assert_eq!(read(&m, 0x813), S::Unavailable);
    for (field, value) in [(0x78, 0), (0x78, B - 1), (0x80, 30), (0x80, u64::MAX)] {
        let mut broken = m.clone();
        put(&mut broken, ROW + field, value);
        assert_eq!(read(&broken, 0x800), S::Unavailable);
    }
}

// 0x420adb0 constructs a zero position for a missing user or asset.
// Projecting through 0x38bede0 preserves only the fourth and fifth words.
fn empty_position(id: u32, mode: u8) -> Vec<u8> {
    let mut m = fixture();
    put(&mut m, ROW + 8, B + 0x1000);
    put(&mut m, ROW + 16, 3);
    put(&mut m, ROW + 0x50, 1);
    put(&mut m, ROW + 0x70, 0);
    m[0x1058..0x105c].copy_from_slice(&id.to_le_bytes());
    m[0x105c] = mode;
    m
}

fn default_hit(leverage: u8, isolated: u8) -> S {
    let mut bytes = vec![0; 160];
    bytes[127] = leverage;
    bytes[159] = isolated;
    S::Output(R::Ok {
        gas_used: COST,
        bytes,
    })
}

#[test]
fn default_builtin_tables_and_projection() {
    for table in 0..50 {
        for (mode, tag) in [(0, 0), (1, 1), (2, 1), (255, 1)] {
            let mut m = empty_position(table, mode);
            let leverage = match table {
                0 => 3,
                1..=19 => table as u8,
                _ => 20,
            };
            for suffix in [0x800, 0x813] {
                assert_eq!(run(&m, suffix, 10002, COST), default_hit(leverage, tag));
                assert_eq!(run(&m, suffix, 10002, COST - 1), S::Output(R::OutOfGas));
            }
            // The singleton user's existing tree lacks 10002. A different
            // user and a missing root take the same default branch.
            put(&mut m, ROW + 0x70, 1);
            assert_eq!(run(&m, 0x813, 10002, COST), default_hit(leverage, tag));
            put(&mut m, USER + 8, 0);
            assert_eq!(run(&m, 0x813, 10002, COST), default_hit(leverage, tag));
            m[USER + 128] ^= 1;
            assert_eq!(run(&m, 0x813, 10002, COST), default_hit(leverage, tag));
        }
    }
    let mut m = empty_position(1, 0);
    assert_eq!(run(&m[..0x105c], 0x813, 10002, COST), S::Unavailable);
    put(&mut m, ROW + 0x50, 2);
    assert_eq!(run(&m, 0x813, 10002, COST), S::Unavailable);
    // An actual record bypasses the default metadata entirely.
    put(&mut m, ROW + 0x70, 1);
    record(&mut m, LEAF, 1);
    assert_eq!(run(&m, 0x813, 10001, COST), expected(1));
}

#[test]
fn default_custom_table_and_tier_deques() {
    let mut m = empty_position(u32::MAX, 2);
    put(&mut m, ROW + 0x30, 2);
    put(&mut m, ROW + 0x38, B + ROOT as u64);
    put(&mut m, ROW + 0x40, 1);
    put(&mut m, ROW + 0x48, 2);
    put(&mut m, ROOT + 72, 50);
    // The 32-bit key is followed by four ignored bytes.
    put(&mut m, ROOT, 0xdeadbeefffffffff);
    let tiers = ROOT + 8 + 0x18;
    assert_eq!(run(&m, 0x800, 10002, COST), default_hit(3, 1));
    put(&mut m, tiers, 4);
    put(&mut m, tiers + 8, B + LEAF as u64);
    put(&mut m, tiers + 16, 3);
    put(&mut m, tiers + 24, 2);
    put(&mut m, LEAF + 32, 19);
    for (raw, leverage) in [(0x7fff_0005, 5), (20, 20), (21, 20), (255, 20)] {
        put(&mut m, LEAF + 3 * 40 + 32, raw);
        assert_eq!(run(&m, 0x813, 10002, COST), default_hit(leverage, 1));
    }
    put(&mut m, tiers + 16, 4);
    assert_eq!(run(&m, 0x813, 10002, COST), S::Unavailable);
    m[0x1058..0x105c].copy_from_slice(&51u32.to_le_bytes());
    assert_eq!(run(&m, 0x813, 10002, COST), S::Unavailable);
}

#[test]
fn default_custom_table_and_tier_trees() {
    let mut m = empty_position(50, 0);
    put(&mut m, ROW + 0x30, 1 << 63);
    put(&mut m, ROW + 0x38, B + ROOT as u64);
    put(&mut m, ROW + 0x40, 1);
    put(&mut m, ROOT + 0x2c8, 100);
    m[ROOT + 0x2f6] = 1;
    put(&mut m, ROOT + 0x2f8, B + LEAF as u64);
    put(&mut m, LEAF + 0x2c8, 50);
    m[LEAF + 0x2f6] = 1;
    let tiers = LEAF + 0x18;
    put(&mut m, tiers, 1 << 63);
    put(&mut m, tiers + 8, B + 0x1c00);
    put(&mut m, tiers + 16, 1);
    put(&mut m, 0x1dc8, B + 0x1e00);
    m[0x1fc2] = 1;
    m[0x1e18] = 17;
    assert_eq!(run(&m, 0x813, 10002, COST), default_hit(17, 0));
    m[0x1fc2] = 0;
    assert_eq!(run(&m, 0x813, 10002, COST), default_hit(3, 0));
    m[0x1fc2] = 12;
    assert_eq!(run(&m, 0x813, 10002, COST), S::Unavailable);
    m[0x1fc2] = 1;
    put(&mut m, tiers + 16, 64);
    assert_eq!(run(&m, 0x813, 10002, COST), S::Unavailable);
    put(&mut m, tiers + 8, 0);
    assert_eq!(run(&m, 0x813, 10002, COST), default_hit(3, 0));
    m[LEAF + 0x2f6] = 12;
    assert_eq!(run(&m, 0x813, 10002, COST), S::Unavailable);
}
