#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::fmt::{self, Arguments};

// ============================================================================
// 1. Rust 1.95.0 format_args! templates (abci + action-dispatch)
// ============================================================================

#[inline(never)]
pub fn fmt_abci_warn_heights(a: &str, b: &str, c: &str, d: &str, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!("{a} WARN >>> {b} @@ {c} @@ [heights: {d}]\n\n"))
}

#[inline(never)]
pub fn fmt_abci_digest_mismatch(
    h: &u64, got: &str, quorum: &str, saved_h: &u64, state_path: &str, ckpt_path: &str,
    sink: &mut dyn fmt::Write,
) -> fmt::Result {
    sink.write_fmt(format_args!(
        "computed abci digest at height={h} {got} does not match quorum value {quorum}. Saved state at height={saved_h} to {state_path} and checkpoint to {ckpt_path}"
    ))
}

#[inline(never)]
pub fn fmt_float_prec(x: f64, p: usize, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!("{x:.p$}"))
}

#[inline(never)]
pub fn fmt_hex_0x_pad64(x: &str, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!("0x{x:0>64}"))
}

// ============================================================================
// 2. Numeric, byte-fill, chrono epoch, and Base58 constants
// ============================================================================

pub static U64_PAIR_0_28: [u64; 2] = [0, 28];
pub static USIZE_FIVE_LENGTHS: [usize; 5] = [128, 120, 136, 152, 136];
pub static ADDRESS_ZERO_20: [u8; 20] = [0u8; 20];
pub static QUOTE_FILL_20: [u8; 20] = [b'"'; 20];
// chrono::NaiveDateTime UNIX epoch 1970-01-01 00:00:00: ((1970 << 13) | (1 << 4) | 10) = 0x00f6401a
pub static NAIVE_DATETIME_UNIX_EPOCH: [u32; 3] = [0x00f6401a, 0, 0];

// Standard Bitcoin Base58 alphabet (128-byte ASCII decode table + 58-byte encode table = 186 B)
#[repr(C)]
pub struct Base58Alphabet {
    pub decode: [u8; 128],
    pub encode: [u8; 58],
}

const fn build_bitcoin_base58() -> Base58Alphabet {
    let enc = *b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut dec = [0xffu8; 128];
    let mut i = 0usize;
    while i < 58 {
        dec[enc[i] as usize] = i as u8;
        i += 1;
    }
    Base58Alphabet { decode: dec, encode: enc }
}

pub static BS58_BITCOIN_ALPHABET: Base58Alphabet = build_bitcoin_base58();

// ============================================================================
// 3. String literals (action-dispatch + abci + pointer-reached serde enum names)
// ============================================================================

pub static RODATA_STRINGS: &[&str] = &[
    "%Y-%m-%dT%H:%M:%S%.3fZ",
    "/tmp/abci_state_bad_abci_digest.rmp",
    "/tmp/evm_db_bad_abci_digest",
    "AgentTracker",
    "C",
    "FActionSuccess",
    "FSignedActionResult",
    "FeeTracker",
    "P",
    "Placing trailing stop orders",
    "R",
    "SpotClearinghouse",
    "SpotMeta",
    "Staking user has no staked HYPE",
    "Trading user is not linked to this user.",
    "agent_tracker",
    "allowed_liquidators",
    "already activated",
    "asked to exit when not entered",
    "assertion failed: !self.state.is_frozen()",
    "assertion failed: core.park.is_some()",
    "assertion failed: features_ok",
    "assertion failed: freeze_height >= self.locus.context.height()",
    "assertion failed: round > parent_round",
    "begin_block_logic_guard",
    "can call blocking only when running on the multi-threaded runtime",
    "cannot use USDC as base token",
    "chn",
    "computed exchange abci hash",
    "deployer has active outcomes",
    "deployer label cannot use canonical name",
    "deployer label must be between 2 and 4 characters long",
    "deployer label only accepts lower case characters",
    "deployment disabled",
    "dex_abstraction_enabled",
    "duplicate venue name",
    "eec",
    "er",
    "evm_enabled",
    "f",
    "failed to spawn thread",
    "freeze",
    "funding_distribute_guard",
    "funding_update_guard",
    "hip3_no_cross",
    "hip3_stale_mark_px_guard",
    "initial_usdc_evm_system_balance",
    "invalid deployer",
    "invalid outcome deployer",
    "last_hlp_cancel_time",
    "linked abci state",
    "ln",
    "locus",
    "lvt",
    "min staking duration not met",
    "must have szDecimals <= weiDecimals <= 10",
    "new abci digests reached quorum",
    "no",
    "partial_liquidation_cooldown",
    "perp_deploy_gas_auction",
    "perp_dexs",
    "pmi",
    "pmn",
    "post_only_until_height",
    "post_only_until_time",
    "prune_agent_idx",
    "register_token_gas_auction",
    "rmp",
    "scheduled_freeze_height",
    "serialized abci state",
    "spot_books",
    "spot_disabled",
    "spot_pair_deploy_gas_auction",
    "user_to_evm_to_l1_wei_remaining",
    "ust",
];

// ============================================================================
// 4. LLVM relative switch jump tables (all 17 distinct arm-equivalence patterns)
// ============================================================================

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

// Pattern 00: len=4, distinct=4, matches ['0x5fe634', '0x924490', '0x9244e0']
#[inline(never)]
pub fn jt_p00_n4_d4(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 1001); arm_op(acc, 1003); f(acc, 1002); }
        1 => { arm_op(acc, 1008); f(acc, 1010); arm_op(acc, 1011); }
        2 => { f(acc, 1015); f(acc, 1017); arm_op(acc, 1017); }
        3 => { f(acc, 1022); arm_op(acc, 1024); f(acc, 1023); }
        _ => {}
    }
}

// Pattern 01: len=5, distinct=3, matches ['0x60a730', '0x926b2c']
#[inline(never)]
pub fn jt_p01_n5_d3(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 3 | 4 => { f(acc, 2001); arm_op(acc, 2003); f(acc, 2002); }
        1 => { arm_op(acc, 2008); f(acc, 2010); arm_op(acc, 2011); }
        2 => { f(acc, 2015); f(acc, 2017); arm_op(acc, 2017); }
        _ => {}
    }
}

// Pattern 02: len=5, distinct=4, matches ['0x7c7608']
#[inline(never)]
pub fn jt_p02_n5_d4(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 3001); arm_op(acc, 3003); f(acc, 3002); }
        1 => { arm_op(acc, 3008); f(acc, 3010); arm_op(acc, 3011); }
        2 | 4 => { f(acc, 3015); f(acc, 3017); arm_op(acc, 3017); }
        3 => { f(acc, 3022); arm_op(acc, 3024); f(acc, 3023); }
        _ => {}
    }
}

// Pattern 03: len=5, distinct=5, matches ['0x60a744', '0x926b40', '0x926b54', '0x926ba8', '0x926bbc']
#[inline(never)]
pub fn jt_p03_n5_d5(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 4001); arm_op(acc, 4003); f(acc, 4002); }
        1 => { arm_op(acc, 4008); f(acc, 4010); arm_op(acc, 4011); }
        2 => { f(acc, 4015); f(acc, 4017); arm_op(acc, 4017); }
        3 => { f(acc, 4022); arm_op(acc, 4024); f(acc, 4023); }
        4 => { arm_op(acc, 4029); f(acc, 4031); arm_op(acc, 4032); }
        _ => {}
    }
}

// Pattern 04: len=6, distinct=6, matches ['0x7c75c0']
#[inline(never)]
pub fn jt_p04_n6_d6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 5001); arm_op(acc, 5003); f(acc, 5002); }
        1 => { arm_op(acc, 5008); f(acc, 5010); arm_op(acc, 5011); }
        2 => { f(acc, 5015); f(acc, 5017); arm_op(acc, 5017); }
        3 => { f(acc, 5022); arm_op(acc, 5024); f(acc, 5023); }
        4 => { arm_op(acc, 5029); f(acc, 5031); arm_op(acc, 5032); }
        5 => { f(acc, 5036); f(acc, 5038); arm_op(acc, 5038); }
        _ => {}
    }
}

// Pattern 05: len=7, distinct=5, matches ['0x5fe590']
#[inline(never)]
pub fn jt_p05_n7_d5(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 | 2 => { f(acc, 6001); arm_op(acc, 6003); f(acc, 6002); }
        3 => { arm_op(acc, 6008); f(acc, 6010); arm_op(acc, 6011); }
        4 => { f(acc, 6015); f(acc, 6017); arm_op(acc, 6017); }
        5 => { f(acc, 6022); arm_op(acc, 6024); f(acc, 6023); }
        6 => { arm_op(acc, 6029); f(acc, 6031); arm_op(acc, 6032); }
        _ => {}
    }
}

// Pattern 06: len=7, distinct=4, matches ['0x5f7a1c', '0x919ce8', '0x919d20']
#[inline(never)]
pub fn jt_p06_n7_d4(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 4 => { f(acc, 7001); arm_op(acc, 7003); f(acc, 7002); }
        1 | 5 | 6 => { arm_op(acc, 7008); f(acc, 7010); arm_op(acc, 7011); }
        2 => { f(acc, 7015); f(acc, 7017); arm_op(acc, 7017); }
        3 => { f(acc, 7022); arm_op(acc, 7024); f(acc, 7023); }
        _ => {}
    }
}

// Pattern 07: len=7, distinct=6, matches ['0x5f7a38', '0x60a520', '0x60a53c', '0x919d04', '0x919d3c', '0x926a9c', '0x926ab8', '0x926ad4', '0x926af0']
#[inline(never)]
pub fn jt_p07_n7_d6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 8001); arm_op(acc, 8003); f(acc, 8002); }
        1 | 6 => { arm_op(acc, 8008); f(acc, 8010); arm_op(acc, 8011); }
        2 => { f(acc, 8015); f(acc, 8017); arm_op(acc, 8017); }
        3 => { f(acc, 8022); arm_op(acc, 8024); f(acc, 8023); }
        4 => { arm_op(acc, 8029); f(acc, 8031); arm_op(acc, 8032); }
        5 => { f(acc, 8036); f(acc, 8038); arm_op(acc, 8038); }
        _ => {}
    }
}

// Pattern 08: len=15, distinct=15, matches ['0x914de4']
#[inline(never)]
pub fn jt_p08_n15_d15(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 9001); arm_op(acc, 9003); f(acc, 9002); }
        1 => { arm_op(acc, 9008); f(acc, 9010); arm_op(acc, 9011); }
        2 => { f(acc, 9015); f(acc, 9017); arm_op(acc, 9017); }
        3 => { f(acc, 9022); arm_op(acc, 9024); f(acc, 9023); }
        4 => { arm_op(acc, 9029); f(acc, 9031); arm_op(acc, 9032); }
        5 => { f(acc, 9036); f(acc, 9038); arm_op(acc, 9038); }
        6 => { f(acc, 9043); arm_op(acc, 9045); f(acc, 9044); }
        7 => { arm_op(acc, 9050); f(acc, 9052); arm_op(acc, 9053); }
        8 => { f(acc, 9057); f(acc, 9059); arm_op(acc, 9059); }
        9 => { f(acc, 9064); arm_op(acc, 9066); f(acc, 9065); }
        10 => { arm_op(acc, 9071); f(acc, 9073); arm_op(acc, 9074); }
        11 => { f(acc, 9078); f(acc, 9080); arm_op(acc, 9080); }
        12 => { f(acc, 9085); arm_op(acc, 9087); f(acc, 9086); }
        13 => { arm_op(acc, 9092); f(acc, 9094); arm_op(acc, 9095); }
        14 => { f(acc, 9099); f(acc, 9101); arm_op(acc, 9101); }
        _ => {}
    }
}

// Pattern 09: len=16, distinct=16, matches ['0x5fe5f4', '0x924450', '0x9244a0']
#[inline(never)]
pub fn jt_p09_n16_d16(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 10001); arm_op(acc, 10003); f(acc, 10002); }
        1 => { arm_op(acc, 10008); f(acc, 10010); arm_op(acc, 10011); }
        2 => { f(acc, 10015); f(acc, 10017); arm_op(acc, 10017); }
        3 => { f(acc, 10022); arm_op(acc, 10024); f(acc, 10023); }
        4 => { arm_op(acc, 10029); f(acc, 10031); arm_op(acc, 10032); }
        5 => { f(acc, 10036); f(acc, 10038); arm_op(acc, 10038); }
        6 => { f(acc, 10043); arm_op(acc, 10045); f(acc, 10044); }
        7 => { arm_op(acc, 10050); f(acc, 10052); arm_op(acc, 10053); }
        8 => { f(acc, 10057); f(acc, 10059); arm_op(acc, 10059); }
        9 => { f(acc, 10064); arm_op(acc, 10066); f(acc, 10065); }
        10 => { arm_op(acc, 10071); f(acc, 10073); arm_op(acc, 10074); }
        11 => { f(acc, 10078); f(acc, 10080); arm_op(acc, 10080); }
        12 => { f(acc, 10085); arm_op(acc, 10087); f(acc, 10086); }
        13 => { arm_op(acc, 10092); f(acc, 10094); arm_op(acc, 10095); }
        14 => { f(acc, 10099); f(acc, 10101); arm_op(acc, 10101); }
        15 => { f(acc, 10106); arm_op(acc, 10108); f(acc, 10107); }
        _ => {}
    }
}

// Pattern 10: len=18, distinct=13, matches ['0x5fe5ac', '0x91e328', '0x91e370']
#[inline(never)]
pub fn jt_p10_n18_d13(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 => { f(acc, 11001); arm_op(acc, 11003); f(acc, 11002); }
        2 => { arm_op(acc, 11008); f(acc, 11010); arm_op(acc, 11011); }
        3 => { f(acc, 11015); f(acc, 11017); arm_op(acc, 11017); }
        4 | 11 | 14 => { f(acc, 11022); arm_op(acc, 11024); f(acc, 11023); }
        5 => { arm_op(acc, 11029); f(acc, 11031); arm_op(acc, 11032); }
        6 => { f(acc, 11036); f(acc, 11038); arm_op(acc, 11038); }
        7 => { f(acc, 11043); arm_op(acc, 11045); f(acc, 11044); }
        8 | 9 | 10 => { arm_op(acc, 11050); f(acc, 11052); arm_op(acc, 11053); }
        12 => { f(acc, 11057); f(acc, 11059); arm_op(acc, 11059); }
        13 => { f(acc, 11064); arm_op(acc, 11066); f(acc, 11065); }
        15 => { arm_op(acc, 11071); f(acc, 11073); arm_op(acc, 11074); }
        16 => { f(acc, 11078); f(acc, 11080); arm_op(acc, 11080); }
        17 => { f(acc, 11085); arm_op(acc, 11087); f(acc, 11086); }
        _ => {}
    }
}

// Pattern 11: len=18, distinct=18, matches ['0x5fe548']
#[inline(never)]
pub fn jt_p11_n18_d18(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 12001); arm_op(acc, 12003); f(acc, 12002); }
        1 => { arm_op(acc, 12008); f(acc, 12010); arm_op(acc, 12011); }
        2 => { f(acc, 12015); f(acc, 12017); arm_op(acc, 12017); }
        3 => { f(acc, 12022); arm_op(acc, 12024); f(acc, 12023); }
        4 => { arm_op(acc, 12029); f(acc, 12031); arm_op(acc, 12032); }
        5 => { f(acc, 12036); f(acc, 12038); arm_op(acc, 12038); }
        6 => { f(acc, 12043); arm_op(acc, 12045); f(acc, 12044); }
        7 => { arm_op(acc, 12050); f(acc, 12052); arm_op(acc, 12053); }
        8 => { f(acc, 12057); f(acc, 12059); arm_op(acc, 12059); }
        9 => { f(acc, 12064); arm_op(acc, 12066); f(acc, 12065); }
        10 => { arm_op(acc, 12071); f(acc, 12073); arm_op(acc, 12074); }
        11 => { f(acc, 12078); f(acc, 12080); arm_op(acc, 12080); }
        12 => { f(acc, 12085); arm_op(acc, 12087); f(acc, 12086); }
        13 => { arm_op(acc, 12092); f(acc, 12094); arm_op(acc, 12095); }
        14 => { f(acc, 12099); f(acc, 12101); arm_op(acc, 12101); }
        15 => { f(acc, 12106); arm_op(acc, 12108); f(acc, 12107); }
        16 => { arm_op(acc, 12113); f(acc, 12115); arm_op(acc, 12116); }
        17 => { f(acc, 12120); f(acc, 12122); arm_op(acc, 12122); }
        _ => {}
    }
}

// Pattern 12: len=24, distinct=6, matches ['0x7bf998']
#[inline(never)]
pub fn jt_p12_n24_d6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 12 | 13 | 14 => { f(acc, 13001); arm_op(acc, 13003); f(acc, 13002); }
        8 | 9 | 23 => { arm_op(acc, 13008); f(acc, 13010); arm_op(acc, 13011); }
        10 => { f(acc, 13015); f(acc, 13017); arm_op(acc, 13017); }
        11 | 16 | 17 | 18 | 19 | 20 | 22 => { f(acc, 13022); arm_op(acc, 13024); f(acc, 13023); }
        15 => { arm_op(acc, 13029); f(acc, 13031); arm_op(acc, 13032); }
        21 => { f(acc, 13036); f(acc, 13038); arm_op(acc, 13038); }
        _ => {}
    }
}

// Pattern 13: len=92, distinct=36, matches ['0x915b34', '0x915ca4']
#[inline(never)]
pub fn jt_p13_n92_d36(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 | 5 | 6 | 8 | 9 | 11 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 30 | 31 | 33 | 34 | 41 | 45 | 46 | 47 | 49 | 50 | 53 | 54 | 55 | 56 | 58 | 60 | 61 | 63 | 64 | 65 | 66 | 67 | 70 | 72 | 73 | 74 | 76 | 77 | 78 | 80 | 83 | 84 | 85 | 86 | 87 => { f(acc, 14001); arm_op(acc, 14003); f(acc, 14002); }
        2 => { arm_op(acc, 14008); f(acc, 14010); arm_op(acc, 14011); }
        3 => { f(acc, 14015); f(acc, 14017); arm_op(acc, 14017); }
        4 => { f(acc, 14022); arm_op(acc, 14024); f(acc, 14023); }
        7 => { arm_op(acc, 14029); f(acc, 14031); arm_op(acc, 14032); }
        10 => { f(acc, 14036); f(acc, 14038); arm_op(acc, 14038); }
        12 => { f(acc, 14043); arm_op(acc, 14045); f(acc, 14044); }
        13 => { arm_op(acc, 14050); f(acc, 14052); arm_op(acc, 14053); }
        14 => { f(acc, 14057); f(acc, 14059); arm_op(acc, 14059); }
        29 => { f(acc, 14064); arm_op(acc, 14066); f(acc, 14065); }
        32 => { arm_op(acc, 14071); f(acc, 14073); arm_op(acc, 14074); }
        35 | 37 => { f(acc, 14078); f(acc, 14080); arm_op(acc, 14080); }
        36 => { f(acc, 14085); arm_op(acc, 14087); f(acc, 14086); }
        38 => { arm_op(acc, 14092); f(acc, 14094); arm_op(acc, 14095); }
        39 => { f(acc, 14099); f(acc, 14101); arm_op(acc, 14101); }
        40 => { f(acc, 14106); arm_op(acc, 14108); f(acc, 14107); }
        42 => { arm_op(acc, 14113); f(acc, 14115); arm_op(acc, 14116); }
        43 => { f(acc, 14120); f(acc, 14122); arm_op(acc, 14122); }
        44 => { f(acc, 14127); arm_op(acc, 14129); f(acc, 14128); }
        48 => { arm_op(acc, 14134); f(acc, 14136); arm_op(acc, 14137); }
        51 => { f(acc, 14141); f(acc, 14143); arm_op(acc, 14143); }
        52 => { f(acc, 14148); arm_op(acc, 14150); f(acc, 14149); }
        57 => { arm_op(acc, 14155); f(acc, 14157); arm_op(acc, 14158); }
        59 => { f(acc, 14162); f(acc, 14164); arm_op(acc, 14164); }
        62 => { f(acc, 14169); arm_op(acc, 14171); f(acc, 14170); }
        68 => { arm_op(acc, 14176); f(acc, 14178); arm_op(acc, 14179); }
        69 => { f(acc, 14183); f(acc, 14185); arm_op(acc, 14185); }
        71 => { f(acc, 14190); arm_op(acc, 14192); f(acc, 14191); }
        75 => { arm_op(acc, 14197); f(acc, 14199); arm_op(acc, 14200); }
        79 => { f(acc, 14204); f(acc, 14206); arm_op(acc, 14206); }
        81 => { f(acc, 14211); arm_op(acc, 14213); f(acc, 14212); }
        82 => { arm_op(acc, 14218); f(acc, 14220); arm_op(acc, 14221); }
        88 => { f(acc, 14225); f(acc, 14227); arm_op(acc, 14227); }
        89 => { f(acc, 14232); arm_op(acc, 14234); f(acc, 14233); }
        90 => { arm_op(acc, 14239); f(acc, 14241); arm_op(acc, 14242); }
        91 => { f(acc, 14246); f(acc, 14248); arm_op(acc, 14248); }
        _ => {}
    }
}

// Pattern 14: len=92, distinct=8, matches ['0x79ae40']
#[inline(never)]
pub fn jt_p14_n92_d8(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 15001); arm_op(acc, 15003); f(acc, 15002); }
        1 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 13 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37 | 38 | 39 | 40 | 41 | 42 | 43 | 45 | 46 | 47 | 48 | 49 | 50 | 51 | 53 | 54 | 55 | 56 | 57 | 58 | 59 | 60 | 61 | 62 | 63 | 64 | 65 | 66 | 67 | 68 | 69 | 70 | 71 | 72 | 73 | 74 | 75 | 76 | 77 | 78 | 79 | 80 | 81 | 82 | 83 | 84 | 85 | 86 | 87 | 88 | 89 | 90 | 91 => { arm_op(acc, 15008); f(acc, 15010); arm_op(acc, 15011); }
        2 => { f(acc, 15015); f(acc, 15017); arm_op(acc, 15017); }
        3 | 4 => { f(acc, 15022); arm_op(acc, 15024); f(acc, 15023); }
        12 => { arm_op(acc, 15029); f(acc, 15031); arm_op(acc, 15032); }
        14 => { f(acc, 15036); f(acc, 15038); arm_op(acc, 15038); }
        44 => { f(acc, 15043); arm_op(acc, 15045); f(acc, 15044); }
        52 => { arm_op(acc, 15050); f(acc, 15052); arm_op(acc, 15053); }
        _ => {}
    }
}

// Pattern 15: len=92, distinct=19, matches ['0x914eb8', '0x915028']
#[inline(never)]
pub fn jt_p15_n92_d19(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 18 | 28 | 72 | 74 | 78 | 79 => { f(acc, 16001); arm_op(acc, 16003); f(acc, 16002); }
        1 | 5 | 6 | 8 | 9 | 11 | 15 | 16 | 17 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 29 | 30 | 31 | 32 | 33 | 34 | 40 | 41 | 45 | 46 | 47 | 48 | 49 | 50 | 51 | 53 | 54 | 55 | 56 | 57 | 58 | 59 | 60 | 61 | 62 | 63 | 64 | 65 | 66 | 67 | 68 | 69 | 70 | 71 | 73 | 75 | 76 | 77 | 80 | 81 | 82 | 83 | 84 | 85 | 86 | 87 | 88 | 90 | 91 => { arm_op(acc, 16008); f(acc, 16010); arm_op(acc, 16011); }
        2 => { f(acc, 16015); f(acc, 16017); arm_op(acc, 16017); }
        3 => { f(acc, 16022); arm_op(acc, 16024); f(acc, 16023); }
        4 => { arm_op(acc, 16029); f(acc, 16031); arm_op(acc, 16032); }
        7 => { f(acc, 16036); f(acc, 16038); arm_op(acc, 16038); }
        10 => { f(acc, 16043); arm_op(acc, 16045); f(acc, 16044); }
        12 => { arm_op(acc, 16050); f(acc, 16052); arm_op(acc, 16053); }
        13 => { f(acc, 16057); f(acc, 16059); arm_op(acc, 16059); }
        14 => { f(acc, 16064); arm_op(acc, 16066); f(acc, 16065); }
        35 | 37 => { arm_op(acc, 16071); f(acc, 16073); arm_op(acc, 16074); }
        36 => { f(acc, 16078); f(acc, 16080); arm_op(acc, 16080); }
        38 => { f(acc, 16085); arm_op(acc, 16087); f(acc, 16086); }
        39 => { arm_op(acc, 16092); f(acc, 16094); arm_op(acc, 16095); }
        42 => { f(acc, 16099); f(acc, 16101); arm_op(acc, 16101); }
        43 => { f(acc, 16106); arm_op(acc, 16108); f(acc, 16107); }
        44 => { arm_op(acc, 16113); f(acc, 16115); arm_op(acc, 16116); }
        52 => { f(acc, 16120); f(acc, 16122); arm_op(acc, 16122); }
        89 => { f(acc, 16127); arm_op(acc, 16129); f(acc, 16128); }
        _ => {}
    }
}

// Pattern 16: len=92, distinct=92, matches ['0x92671c', '0x92688c', '0x927c78']
#[inline(never)]
pub fn jt_p16_n92_d92(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 17001); arm_op(acc, 17003); f(acc, 17002); }
        1 => { arm_op(acc, 17008); f(acc, 17010); arm_op(acc, 17011); }
        2 => { f(acc, 17015); f(acc, 17017); arm_op(acc, 17017); }
        3 => { f(acc, 17022); arm_op(acc, 17024); f(acc, 17023); }
        4 => { arm_op(acc, 17029); f(acc, 17031); arm_op(acc, 17032); }
        5 => { f(acc, 17036); f(acc, 17038); arm_op(acc, 17038); }
        6 => { f(acc, 17043); arm_op(acc, 17045); f(acc, 17044); }
        7 => { arm_op(acc, 17050); f(acc, 17052); arm_op(acc, 17053); }
        8 => { f(acc, 17057); f(acc, 17059); arm_op(acc, 17059); }
        9 => { f(acc, 17064); arm_op(acc, 17066); f(acc, 17065); }
        10 => { arm_op(acc, 17071); f(acc, 17073); arm_op(acc, 17074); }
        11 => { f(acc, 17078); f(acc, 17080); arm_op(acc, 17080); }
        12 => { f(acc, 17085); arm_op(acc, 17087); f(acc, 17086); }
        13 => { arm_op(acc, 17092); f(acc, 17094); arm_op(acc, 17095); }
        14 => { f(acc, 17099); f(acc, 17101); arm_op(acc, 17101); }
        15 => { f(acc, 17106); arm_op(acc, 17108); f(acc, 17107); }
        16 => { arm_op(acc, 17113); f(acc, 17115); arm_op(acc, 17116); }
        17 => { f(acc, 17120); f(acc, 17122); arm_op(acc, 17122); }
        18 => { f(acc, 17127); arm_op(acc, 17129); f(acc, 17128); }
        19 => { arm_op(acc, 17134); f(acc, 17136); arm_op(acc, 17137); }
        20 => { f(acc, 17141); f(acc, 17143); arm_op(acc, 17143); }
        21 => { f(acc, 17148); arm_op(acc, 17150); f(acc, 17149); }
        22 => { arm_op(acc, 17155); f(acc, 17157); arm_op(acc, 17158); }
        23 => { f(acc, 17162); f(acc, 17164); arm_op(acc, 17164); }
        24 => { f(acc, 17169); arm_op(acc, 17171); f(acc, 17170); }
        25 => { arm_op(acc, 17176); f(acc, 17178); arm_op(acc, 17179); }
        26 => { f(acc, 17183); f(acc, 17185); arm_op(acc, 17185); }
        27 => { f(acc, 17190); arm_op(acc, 17192); f(acc, 17191); }
        28 => { arm_op(acc, 17197); f(acc, 17199); arm_op(acc, 17200); }
        29 => { f(acc, 17204); f(acc, 17206); arm_op(acc, 17206); }
        30 => { f(acc, 17211); arm_op(acc, 17213); f(acc, 17212); }
        31 => { arm_op(acc, 17218); f(acc, 17220); arm_op(acc, 17221); }
        32 => { f(acc, 17225); f(acc, 17227); arm_op(acc, 17227); }
        33 => { f(acc, 17232); arm_op(acc, 17234); f(acc, 17233); }
        34 => { arm_op(acc, 17239); f(acc, 17241); arm_op(acc, 17242); }
        35 => { f(acc, 17246); f(acc, 17248); arm_op(acc, 17248); }
        36 => { f(acc, 17253); arm_op(acc, 17255); f(acc, 17254); }
        37 => { arm_op(acc, 17260); f(acc, 17262); arm_op(acc, 17263); }
        38 => { f(acc, 17267); f(acc, 17269); arm_op(acc, 17269); }
        39 => { f(acc, 17274); arm_op(acc, 17276); f(acc, 17275); }
        40 => { arm_op(acc, 17281); f(acc, 17283); arm_op(acc, 17284); }
        41 => { f(acc, 17288); f(acc, 17290); arm_op(acc, 17290); }
        42 => { f(acc, 17295); arm_op(acc, 17297); f(acc, 17296); }
        43 => { arm_op(acc, 17302); f(acc, 17304); arm_op(acc, 17305); }
        44 => { f(acc, 17309); f(acc, 17311); arm_op(acc, 17311); }
        45 => { f(acc, 17316); arm_op(acc, 17318); f(acc, 17317); }
        46 => { arm_op(acc, 17323); f(acc, 17325); arm_op(acc, 17326); }
        47 => { f(acc, 17330); f(acc, 17332); arm_op(acc, 17332); }
        48 => { f(acc, 17337); arm_op(acc, 17339); f(acc, 17338); }
        49 => { arm_op(acc, 17344); f(acc, 17346); arm_op(acc, 17347); }
        50 => { f(acc, 17351); f(acc, 17353); arm_op(acc, 17353); }
        51 => { f(acc, 17358); arm_op(acc, 17360); f(acc, 17359); }
        52 => { arm_op(acc, 17365); f(acc, 17367); arm_op(acc, 17368); }
        53 => { f(acc, 17372); f(acc, 17374); arm_op(acc, 17374); }
        54 => { f(acc, 17379); arm_op(acc, 17381); f(acc, 17380); }
        55 => { arm_op(acc, 17386); f(acc, 17388); arm_op(acc, 17389); }
        56 => { f(acc, 17393); f(acc, 17395); arm_op(acc, 17395); }
        57 => { f(acc, 17400); arm_op(acc, 17402); f(acc, 17401); }
        58 => { arm_op(acc, 17407); f(acc, 17409); arm_op(acc, 17410); }
        59 => { f(acc, 17414); f(acc, 17416); arm_op(acc, 17416); }
        60 => { f(acc, 17421); arm_op(acc, 17423); f(acc, 17422); }
        61 => { arm_op(acc, 17428); f(acc, 17430); arm_op(acc, 17431); }
        62 => { f(acc, 17435); f(acc, 17437); arm_op(acc, 17437); }
        63 => { f(acc, 17442); arm_op(acc, 17444); f(acc, 17443); }
        64 => { arm_op(acc, 17449); f(acc, 17451); arm_op(acc, 17452); }
        65 => { f(acc, 17456); f(acc, 17458); arm_op(acc, 17458); }
        66 => { f(acc, 17463); arm_op(acc, 17465); f(acc, 17464); }
        67 => { arm_op(acc, 17470); f(acc, 17472); arm_op(acc, 17473); }
        68 => { f(acc, 17477); f(acc, 17479); arm_op(acc, 17479); }
        69 => { f(acc, 17484); arm_op(acc, 17486); f(acc, 17485); }
        70 => { arm_op(acc, 17491); f(acc, 17493); arm_op(acc, 17494); }
        71 => { f(acc, 17498); f(acc, 17500); arm_op(acc, 17500); }
        72 => { f(acc, 17505); arm_op(acc, 17507); f(acc, 17506); }
        73 => { arm_op(acc, 17512); f(acc, 17514); arm_op(acc, 17515); }
        74 => { f(acc, 17519); f(acc, 17521); arm_op(acc, 17521); }
        75 => { f(acc, 17526); arm_op(acc, 17528); f(acc, 17527); }
        76 => { arm_op(acc, 17533); f(acc, 17535); arm_op(acc, 17536); }
        77 => { f(acc, 17540); f(acc, 17542); arm_op(acc, 17542); }
        78 => { f(acc, 17547); arm_op(acc, 17549); f(acc, 17548); }
        79 => { arm_op(acc, 17554); f(acc, 17556); arm_op(acc, 17557); }
        80 => { f(acc, 17561); f(acc, 17563); arm_op(acc, 17563); }
        81 => { f(acc, 17568); arm_op(acc, 17570); f(acc, 17569); }
        82 => { arm_op(acc, 17575); f(acc, 17577); arm_op(acc, 17578); }
        83 => { f(acc, 17582); f(acc, 17584); arm_op(acc, 17584); }
        84 => { f(acc, 17589); arm_op(acc, 17591); f(acc, 17590); }
        85 => { arm_op(acc, 17596); f(acc, 17598); arm_op(acc, 17599); }
        86 => { f(acc, 17603); f(acc, 17605); arm_op(acc, 17605); }
        87 => { f(acc, 17610); arm_op(acc, 17612); f(acc, 17611); }
        88 => { arm_op(acc, 17617); f(acc, 17619); arm_op(acc, 17620); }
        89 => { f(acc, 17624); f(acc, 17626); arm_op(acc, 17626); }
        90 => { f(acc, 17631); arm_op(acc, 17633); f(acc, 17632); }
        91 => { arm_op(acc, 17638); f(acc, 17640); arm_op(acc, 17641); }
        _ => {}
    }
}

// ============================================================================
// 5. .data.rel.ro registrable objects
// ============================================================================

// 5a. 17 x 40-byte SerdeVariantDesc structs (action-dispatch: 16 reloc + 24 non-reloc)
#[repr(C)]
pub struct SerdeVariantDesc {
    pub enum_name: &'static str,
    pub variant_name: &'static str,
    pub variant_index: usize,
}

pub static VARIANT_DESC_00: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "order",
    variant_index: 0,
};
pub static VARIANT_DESC_01: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "cancel",
    variant_index: 1,
};
pub static VARIANT_DESC_02: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "createVault",
    variant_index: 2,
};
pub static VARIANT_DESC_03: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "liquidation",
    variant_index: 3,
};
pub static VARIANT_DESC_04: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "twapOrder",
    variant_index: 4,
};
pub static VARIANT_DESC_05: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "twapCancel",
    variant_index: 5,
};
pub static VARIANT_DESC_06: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "trailingStop",
    variant_index: 6,
};
pub static VARIANT_DESC_07: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "createSubAccount",
    variant_index: 7,
};
pub static VARIANT_DESC_08: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "token",
    variant_index: 8,
};
pub static VARIANT_DESC_09: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "spot",
    variant_index: 9,
};
pub static VARIANT_DESC_10: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "validatorVote",
    variant_index: 10,
};
pub static VARIANT_DESC_11: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "governanceProposal",
    variant_index: 11,
};
pub static VARIANT_DESC_12: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "setGlobal",
    variant_index: 12,
};
pub static VARIANT_DESC_13: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "delayed",
    variant_index: 13,
};
pub static VARIANT_DESC_14: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FActionSuccess",
    variant_name: "default",
    variant_index: 14,
};
pub static VARIANT_DESC_15: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FSignedActionResult",
    variant_name: "ok",
    variant_index: 0,
};
pub static VARIANT_DESC_16: SerdeVariantDesc = SerdeVariantDesc {
    enum_name: "FSignedActionResult",
    variant_name: "err",
    variant_index: 1,
};

// 5b. 16-byte &'static str fat pointer (abci 0x64510f0: "visor_abci_state", len=16)
pub static VISOR_ABCI_STATE_STR: &'static str = "visor_abci_state";

// 5c. abci dyn Trait vtables (32-byte 1-method and 40-byte 2-method vtables)
pub trait OneMethod {
    fn invoke(&self) -> usize;
}

pub struct DropS112A16 {
    pub pad: [u128; 5],
    pub buf: Vec<u8>,
}
impl OneMethod for DropS112A16 {
    #[inline(never)]
    fn invoke(&self) -> usize {
        self.buf.len()
    }
}

pub struct DropS24A8 {
    pub buf: Vec<u8>,
}
impl OneMethod for DropS24A8 {
    #[inline(never)]
    fn invoke(&self) -> usize {
        self.buf.len()
    }
}

pub struct DropS32A8 {
    pub tag: u64,
    pub buf: Vec<u8>,
}
impl OneMethod for DropS32A8 {
    #[inline(never)]
    fn invoke(&self) -> usize {
        self.buf.len().wrapping_add(self.tag as usize)
    }
}

#[derive(Copy, Clone)]
pub struct CopyS8A8(pub u64);
impl OneMethod for CopyS8A8 {
    #[inline(never)]
    fn invoke(&self) -> usize {
        self.0 as usize
    }
}

pub trait TwoMethods {
    fn m0(&self) -> usize;
    fn m1(&self) -> usize;
}

#[derive(Copy, Clone)]
pub struct ZstS0A1;
impl TwoMethods for ZstS0A1 {
    #[inline(never)]
    fn m0(&self) -> usize {
        1
    }
    #[inline(never)]
    fn m1(&self) -> usize {
        2
    }
}

impl TwoMethods for CopyS8A8 {
    #[inline(never)]
    fn m0(&self) -> usize {
        self.0 as usize
    }
    #[inline(never)]
    fn m1(&self) -> usize {
        (self.0 as usize).wrapping_add(1)
    }
}

// Compile-time layout assertions for vtable metadata slots
const _: () = assert!(core::mem::size_of::<DropS112A16>() == 112 && core::mem::align_of::<DropS112A16>() == 16);
const _: () = assert!(core::mem::size_of::<DropS24A8>() == 24 && core::mem::align_of::<DropS24A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS32A8>() == 32 && core::mem::align_of::<DropS32A8>() == 8);
const _: () = assert!(core::mem::size_of::<CopyS8A8>() == 8 && core::mem::align_of::<CopyS8A8>() == 8);
const _: () = assert!(core::mem::size_of::<ZstS0A1>() == 0 && core::mem::align_of::<ZstS0A1>() == 1);

// Exported unsizing coercions prevent LLVM devirtualization and emit real vtables in .data.rel.ro
#[inline(never)]
pub fn unsize_one_s112(x: &DropS112A16) -> &dyn OneMethod {
    x
}
#[inline(never)]
pub fn unsize_one_s24(x: &DropS24A8) -> &dyn OneMethod {
    x
}
#[inline(never)]
pub fn unsize_one_s32(x: &DropS32A8) -> &dyn OneMethod {
    x
}
#[inline(never)]
pub fn unsize_one_s8_copy(x: &CopyS8A8) -> &dyn OneMethod {
    x
}
#[inline(never)]
pub fn unsize_two_zst(x: &ZstS0A1) -> &dyn TwoMethods {
    x
}
#[inline(never)]
pub fn unsize_two_s8_copy(x: &CopyS8A8) -> &dyn TwoMethods {
    x
}

// ============================================================================
// 6. Rule-4 pointer-only .data.rel.ro shape (abci 0x648e5d8, 0x648e5e8: 16 B)
// ============================================================================

static PTR_TARGET_A: u64 = 1;
static PTR_TARGET_B: u64 = 2;
pub static PTR_PAIR_16: [&'static u64; 2] = [&PTR_TARGET_A, &PTR_TARGET_B];

// Keep all statics/functions live in the compiled object.
#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    let mut s = String::new();
    let _ = fmt_abci_warn_heights("a", "b", "c", "d", &mut s);
    let _ = fmt_abci_digest_mismatch(&1, "a", "b", &1, "c", "d", &mut s);
    let _ = fmt_float_prec(1.25, 8, &mut s);
    let _ = fmt_hex_0x_pad64("abcd", &mut s);
    acc = acc
        .wrapping_add(U64_PAIR_0_28[1])
        .wrapping_add(USIZE_FIVE_LENGTHS[0] as u64)
        .wrapping_add(ADDRESS_ZERO_20[0] as u64)
        .wrapping_add(QUOTE_FILL_20[0] as u64)
        .wrapping_add(NAIVE_DATETIME_UNIX_EPOCH[0] as u64)
        .wrapping_add(BS58_BITCOIN_ALPHABET.encode[0] as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(VISOR_ABCI_STATE_STR.len() as u64)
        .wrapping_add(*PTR_PAIR_16[0])
        .wrapping_add(VARIANT_DESC_00.variant_name.len() as u64 + VARIANT_DESC_00.variant_index as u64)
        .wrapping_add(VARIANT_DESC_01.variant_name.len() as u64 + VARIANT_DESC_01.variant_index as u64)
        .wrapping_add(VARIANT_DESC_02.variant_name.len() as u64 + VARIANT_DESC_02.variant_index as u64)
        .wrapping_add(VARIANT_DESC_03.variant_name.len() as u64 + VARIANT_DESC_03.variant_index as u64)
        .wrapping_add(VARIANT_DESC_04.variant_name.len() as u64 + VARIANT_DESC_04.variant_index as u64)
        .wrapping_add(VARIANT_DESC_05.variant_name.len() as u64 + VARIANT_DESC_05.variant_index as u64)
        .wrapping_add(VARIANT_DESC_06.variant_name.len() as u64 + VARIANT_DESC_06.variant_index as u64)
        .wrapping_add(VARIANT_DESC_07.variant_name.len() as u64 + VARIANT_DESC_07.variant_index as u64)
        .wrapping_add(VARIANT_DESC_08.variant_name.len() as u64 + VARIANT_DESC_08.variant_index as u64)
        .wrapping_add(VARIANT_DESC_09.variant_name.len() as u64 + VARIANT_DESC_09.variant_index as u64)
        .wrapping_add(VARIANT_DESC_10.variant_name.len() as u64 + VARIANT_DESC_10.variant_index as u64)
        .wrapping_add(VARIANT_DESC_11.variant_name.len() as u64 + VARIANT_DESC_11.variant_index as u64)
        .wrapping_add(VARIANT_DESC_12.variant_name.len() as u64 + VARIANT_DESC_12.variant_index as u64)
        .wrapping_add(VARIANT_DESC_13.variant_name.len() as u64 + VARIANT_DESC_13.variant_index as u64)
        .wrapping_add(VARIANT_DESC_14.variant_name.len() as u64 + VARIANT_DESC_14.variant_index as u64)
        .wrapping_add(VARIANT_DESC_15.variant_name.len() as u64 + VARIANT_DESC_15.variant_index as u64)
        .wrapping_add(VARIANT_DESC_16.variant_name.len() as u64 + VARIANT_DESC_16.variant_index as u64);
    let _: Arguments<'_> = format_args!("{acc}");
    acc as usize
}
