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
