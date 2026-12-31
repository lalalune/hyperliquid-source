#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::fmt::{self, Arguments};

// ============================================================================
// 1. 4 exchange Rust 1.95.0 format_args! templates
// ============================================================================

#[inline(never)] pub fn fmt_01(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("can only change fee once every {} days", a0)) } // 0x434a84
#[inline(never)] pub fn fmt_02(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("o{}", a0)) } // 0x43d137
#[inline(never)] pub fn fmt_03(a0: &u64, a1: &u64, a2: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("spot={} dust_sum={} rel_diff={}", a0, a1, a2)) } // 0x4481b6
#[inline(never)] pub fn fmt_04(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{{{}}}", a0)) } // 0x449f16

// ============================================================================
// 2. Numeric, float, H160 address, and lookup-table constants
// ============================================================================

pub static F64_PAIR_035_005: [f64; 2] = [0.35, 0.05];
pub static F64_PAIR_DAY_WEEK: [f64; 2] = [86_400.0, 604_800.0];
pub static U64_PAIR_152: [u64; 2] = [152, 152];
pub static U64_PAIR_304: [u64; 2] = [304, 304];
pub static U64_PAIR_0_44: [u64; 2] = [0, 44];
pub static F64_PAIR_100_1M: [f64; 2] = [100.0, 1_000_000.0];
pub static F64_PAIR_003_007: [f64; 2] = [0.03, 0.07];
pub static F64_PAIR_MIN_MONTH: [f64; 2] = [60.0, 2_592_000.0];
pub static U64_QUAD_DEAD: [u64; 4] = [0, 0, 0, 0x0000_0000_adde_0000];
pub static F64_365_25: f64 = 365.25;
pub static F64_NEG_8_5E_5: f64 = -8.5e-5;
pub static F64_1E14: f64 = 100_000_000_000_000.0;
pub static F64_120: f64 = 120.0;
pub static F64_1E10: f64 = 10_000_000_000.0;
pub static F64_15811200: f64 = 15_811_200.0;

pub static H160_ADDR_A150: [u8; 20] = [
    0xa1, 0x50, 0x99, 0xa3, 0x0b, 0xbf, 0x2e, 0x68, 0x94, 0x2d,
    0x6f, 0x4c, 0x43, 0xd7, 0x0d, 0x04, 0xfa, 0xea, 0xb0, 0xa0,
];
pub static H160_ADDR_DFC2: [u8; 20] = [
    0xdf, 0xc2, 0x4b, 0x07, 0x7b, 0xc1, 0x42, 0x5a, 0xd1, 0xde,
    0xa7, 0x5b, 0xcb, 0x6f, 0x81, 0x58, 0xe1, 0x0d, 0xf3, 0x03,
];
pub static H160_ADDR_BB: [u8; 20] = [0xbb; 20];
pub static H160_ADDR_FF: [u8; 20] = [0xff; 20];
pub static H160_ADDR_ZERO: [u8; 20] = [0x00; 20];
pub static H160_ADDR_SYS7: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
];
pub static H160_ADDR_DEAD: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad,
];

pub static CONST_STRUCT_112: [u32; 28] = [
    0x000c_00f1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
pub static U64_OFFSET_TABLE_5: [u64; 5] = [112, 104, 120, 136, 120];
pub static NAIVE_DATETIME_UNIX_EPOCH: [u32; 3] = [0x00f6401a, 0, 0];

// Pointer-reached [u64; 4] tier tables (0x457b00, 0x457d00, 0x457f00) + LLVM relative lookup table (0x602d1c)
static TIER_TABLE_A: [u64; 4] = [100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000];
static TIER_TABLE_B: [u64; 4] = [50_000, 20_000_000_000_000, 5_000_000_000, 20_000_000_000_000];
static TIER_TABLE_C: [u64; 4] = [200_000, 50_000_000_000_000, 10_000_000_000, 50_000_000_000_000];

#[repr(u8)]
#[derive(Copy, Clone)]
pub enum TierKind { A = 0, B = 1, C = 2, D = 3 }

#[inline(never)]
pub fn rel_lut_tier_4(k: TierKind, idx: usize) -> u64 {
    let tbl: &'static [u64; 4] = match k {
        TierKind::A => &TIER_TABLE_A,
        TierKind::B => &TIER_TABLE_B,
        TierKind::C => &TIER_TABLE_C,
        TierKind::D => &TIER_TABLE_A,
    };
    tbl[idx & 3]
}

// ============================================================================
// 3. String literals
// ============================================================================

pub static RODATA_STRINGS: &[&str] = &[
    "1844674407370955",
    ":",
    ":]",
    "Cannot change normal margin mode to strict isolated or no cross margin mode",
    "Custom storage slot of EVM contract does not match sender",
    "Finalization must be sent by the deployer of the HyperEVM contract, and `nonce` field must be the nonce used by the HyperEVM contract deployment transaction",
    "First storage slot of EVM contract does not match sender",
    "HyperCore deployer",
    "HyperEvm not initialized",
    "M",
    "Native token already exists",
    "OutcomeDeployer",
    "P",
    "PURR",
    "Pending EVM contract missing",
    "T",
    "Uint conversion error",
    "action_delayer",
    "active outcome limit exceeded",
    "active question limit exceeded",
    "agent_tracker",
    "all assets must be halted before disabling dex",
    "allowed_liquidators",
    "already disabled by quote token migration",
    "already disabled by validators",
    "ape",
    "apply_bole_liquidations",
    "apw",
    "assertion failed: freeze_height >= self.locus.context.height()",
    "at",
    "at most 10000 genesis users and 2 anchor tokens are allowed",
    "avgPx",
    "begin_block_logic_guard",
    "bog",
    "book_empty_user_states_pruning_guard",
    "bridge2",
    "build_big_evm_block_and_apply_l1_effects",
    "build_small_evm_block_and_apply_l1_effects",
    "bwo",
    "c_staking",
    "can deploy at most one quote token",
    "can only change perp annotation once per day",
    "cancel_aggressive_orders_at_oi_cap",
    "cancel_aggressive_orders_at_open_interest_cap_guard",
    "could not convert perp usdc to spot",
    "cross margin not supported",
    "default_hip3_limits",
    "delay_scale",
    "delayed_actions",
    "deployer has active outcomes",
    "dex_abstraction_enabled",
    "disabled_precompiles",
    "distribute_funding",
    "dp",
    "dts",
    "du",
    "duplicate outcome name and description",
    "ema",
    "enum AbstractionReturn",
    "enum Aqav2Role",
    "error",
    "evm_enabled",
    "externalPerpPxs missing perp",
    "funding_distribute_guard",
    "funding_err_dur_guard",
    "funding_update_guard",
    "gpa",
    "gpc",
    "hil",
    "hip3_no_cross",
    "hip3_stale_mark_px_guard",
    "hlp_start_of_day_account_value",
    "hyper_evm",
    "hyperliquidity",
    "incorrect question deployer",
    "initial_usdc_evm_system_balance",
    "invalid description",
    "invalid fallback outcome",
    "invalid name",
    "invalid question",
    "invalid question settlement fraction",
    "invalid question settlement outcome",
    "invalid settle outcomes",
    "invalid settlement price",
    "invalid template id",
    "invalid template side name",
    "l",
    "last_hlp_cancel_time",
    "ldb",
    "limit exceeded",
    "ln",
    "locus",
    "lvt",
    "max_hlp_withdraw_fraction_per_day",
    "max_order_distance_from_anchor",
    "max_px",
    "mbs",
    "mdb",
    "median_risk_free_rate",
    "min staking duration not met",
    "missing token max_supply",
    "mts",
    "multi_sig_tracker",
    "must unset usdc evm contract first",
    "mut",
    "name cannot start with the template prefix",
    "name too long",
    "named outcome template does not have the question template as parent",
    "ndo",
    "no",
    "not an active outcome deployer",
    "not an outcome deployer",
    "nou",
    "nqu",
    "nts",
    "oh",
    "order_ntl",
    "os",
    "otq",
    "ots",
    "outcome limit exceeded",
    "parent template is not a question template",
    "partial_liquidation_cooldown",
    "pc",
    "perp DEX already migrated",
    "perp DEX not disabled",
    "perp_deploy_gas_auction",
    "perp_dexs",
    "pgp",
    "pma",
    "pmi",
    "pml",
    "pmn",
    "pmv",
    "post_only_until_height",
    "post_only_until_time",
    "prp",
    "prune_agent_idx",
    "prune_book_empty_user_states",
    "pt",
    "pvs",
    "qts",
    "question limit exceeded",
    "question outcomes must be settled to exactly 0 or 1",
    "question settlement must have a winner",
    "question settlement must include all remaining outcomes",
    "quote token (e.g., 1 USDC or USDT)",
    "quote token has empty book side",
    "quote token must have USDC pair",
    "quote token price too far from 1",
    "refresh_hip3_stale_mark_pxs",
    "refresh_main_perp_dex_stale_oracle",
    "register_token_gas_auction",
    "reserve_accumulators",
    "reset_recent_ois",
    "resting",
    "running",
    "scheduled_freeze_height",
    "sd",
    "side name too long",
    "so",
    "spot_books",
    "spot_disabled",
    "spot_pair_deploy_gas_auction",
    "spot_twap_tracker",
    "staking",
    "staking_link_tracker",
    "statuses",
    "sub_account_tracker",
    "success",
    "tem",
    "template",
    "template already registered",
    "template fallback",
    "template is not a question template",
    "template is not a standalone outcome template",
    "template:",
    "too many active outcomes for deployer",
    "too many outcomes deployed today",
    "too many outcomes deployed today for deployer",
    "totalSz",
    "tse",
    "tto",
    "unable to unset usdc evm contract",
    "unused template keyword",
    "uoa",
    "update_funding_rates",
    "user_to_display_name",
    "user_to_evm_state",
    "user_to_evm_to_l1_wei_remaining",
    "user_to_scheduled_cancel",
    "utd",
    "validator_l1_stream_tracker",
    "validator_l1_vote_tracker",
    "validator_l1_vote_tracker_prune_expired",
    "vaults and subaccounts are not allowed in genesis",
    "vnm",
    "vtg",
    "waitingForFill",
    "y",
];

// ============================================================================
// 4. LLVM relative switch jump tables (24 distinct patterns)
// ============================================================================

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

// Pattern 00: len=4, distinct=2 (0,1,0,1), matches ['0x60af30']
#[repr(u8)] #[derive(Copy, Clone)] pub enum FourState0101 { A = 0, B = 1, C = 2, D = 3 }
#[inline(never)] pub fn jt_4_alt_0101(s: FourState0101, c1: bool, c2: bool, acc: &mut u64, f: fn(&mut u64, u64)) -> bool {
    match s {
        FourState0101::A | FourState0101::C => { if !c1 || c2 { f(acc, 1); return false; } }
        FourState0101::B | FourState0101::D => { if !c1 { f(acc, 1); return false; } }
    }
    arm_op(acc, 99); true
}

// Pattern 01: len=4, distinct=4, matches ['0x60a4d0', '0x60a7f0', '0x60a968', '0x60aeec', '0x9269fc', '0x926a0c', '0x926c50', '0x926dc8', '0x9272e4', '0x92745c']
#[inline(never)]
pub fn jt_p01_n4_d4(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 2001); arm_op(acc, 2003); f(acc, 2002); }
        1 => { arm_op(acc, 2008); f(acc, 2010); arm_op(acc, 2011); }
        2 => { f(acc, 2015); f(acc, 2017); arm_op(acc, 2017); }
        3 => { f(acc, 2022); arm_op(acc, 2024); f(acc, 2023); }
        _ => {}
    }
}

// Pattern 02: len=5, distinct=4, matches ['0x927de8', '0x927e10', '0x927e24', '0x927e4c']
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

// Pattern 03: len=5, distinct=5, matches ['0x60a778', '0x91d214', '0x91d228', '0x91d23c', '0x927dfc', '0x927e38']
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

// Pattern 04: len=6, distinct=6, matches ['0x681d5c']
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

// Pattern 05: len=7, distinct=7, matches ['0x5ec930', '0x5ef5a8', '0x5ef5c4', '0x60a78c', '0x7b3824', '0x915204', '0x926bd0', '0x926bec']
#[inline(never)]
pub fn jt_p05_n7_d7(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 6001); arm_op(acc, 6003); f(acc, 6002); }
        1 => { arm_op(acc, 6008); f(acc, 6010); arm_op(acc, 6011); }
        2 => { f(acc, 6015); f(acc, 6017); arm_op(acc, 6017); }
        3 => { f(acc, 6022); arm_op(acc, 6024); f(acc, 6023); }
        4 => { arm_op(acc, 6029); f(acc, 6031); arm_op(acc, 6032); }
        5 => { f(acc, 6036); f(acc, 6038); arm_op(acc, 6038); }
        6 => { f(acc, 6043); arm_op(acc, 6045); f(acc, 6044); }
        _ => {}
    }
}

// Pattern 06: len=8, distinct=5, matches ['0x5ec94c', '0x7b385c']
#[inline(never)]
pub fn jt_p06_n8_d5(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 | 2 | 3 => { f(acc, 7001); arm_op(acc, 7003); f(acc, 7002); }
        4 => { arm_op(acc, 7008); f(acc, 7010); arm_op(acc, 7011); }
        5 => { f(acc, 7015); f(acc, 7017); arm_op(acc, 7017); }
        6 => { f(acc, 7022); arm_op(acc, 7024); f(acc, 7023); }
        7 => { arm_op(acc, 7029); f(acc, 7031); arm_op(acc, 7032); }
        _ => {}
    }
}

// Pattern 07: len=8, distinct=8, matches ['0x5ec96c', '0x7b387c']
#[inline(never)]
pub fn jt_p07_n8_d8(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 8001); arm_op(acc, 8003); f(acc, 8002); }
        1 => { arm_op(acc, 8008); f(acc, 8010); arm_op(acc, 8011); }
        2 => { f(acc, 8015); f(acc, 8017); arm_op(acc, 8017); }
        3 => { f(acc, 8022); arm_op(acc, 8024); f(acc, 8023); }
        4 => { arm_op(acc, 8029); f(acc, 8031); arm_op(acc, 8032); }
        5 => { f(acc, 8036); f(acc, 8038); arm_op(acc, 8038); }
        6 => { f(acc, 8043); arm_op(acc, 8045); f(acc, 8044); }
        7 => { arm_op(acc, 8050); f(acc, 8052); arm_op(acc, 8053); }
        _ => {}
    }
}

// Pattern 08: len=11, distinct=11, matches ['0x7c071c']
#[inline(never)]
pub fn jt_p08_n11_d11(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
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
        _ => {}
    }
}

// Pattern 09: len=12, distinct=7, matches ['0x7c01d8']
#[inline(never)]
pub fn jt_p09_n12_d7(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 10001); arm_op(acc, 10003); f(acc, 10002); }
        1 | 2 | 3 | 5 | 7 | 8 => { arm_op(acc, 10008); f(acc, 10010); arm_op(acc, 10011); }
        4 => { f(acc, 10015); f(acc, 10017); arm_op(acc, 10017); }
        6 => { f(acc, 10022); arm_op(acc, 10024); f(acc, 10023); }
        9 => { arm_op(acc, 10029); f(acc, 10031); arm_op(acc, 10032); }
        10 => { f(acc, 10036); f(acc, 10038); arm_op(acc, 10038); }
        11 => { f(acc, 10043); arm_op(acc, 10045); f(acc, 10044); }
        _ => {}
    }
}

// Pattern 10: len=13, distinct=13, matches ['0x60aefc', '0x927a90', '0x927ac4']
#[inline(never)]
pub fn jt_p10_n13_d13(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 11001); arm_op(acc, 11003); f(acc, 11002); }
        1 => { arm_op(acc, 11008); f(acc, 11010); arm_op(acc, 11011); }
        2 => { f(acc, 11015); f(acc, 11017); arm_op(acc, 11017); }
        3 => { f(acc, 11022); arm_op(acc, 11024); f(acc, 11023); }
        4 => { arm_op(acc, 11029); f(acc, 11031); arm_op(acc, 11032); }
        5 => { f(acc, 11036); f(acc, 11038); arm_op(acc, 11038); }
        6 => { f(acc, 11043); arm_op(acc, 11045); f(acc, 11044); }
        7 => { arm_op(acc, 11050); f(acc, 11052); arm_op(acc, 11053); }
        8 => { f(acc, 11057); f(acc, 11059); arm_op(acc, 11059); }
        9 => { f(acc, 11064); arm_op(acc, 11066); f(acc, 11065); }
        10 => { arm_op(acc, 11071); f(acc, 11073); arm_op(acc, 11074); }
        11 => { f(acc, 11078); f(acc, 11080); arm_op(acc, 11080); }
        12 => { f(acc, 11085); arm_op(acc, 11087); f(acc, 11086); }
        _ => {}
    }
}

// Pattern 11: len=17, distinct=17, matches ['0x60ad68', '0x9271c8', '0x92785c']
#[inline(never)]
pub fn jt_p11_n17_d17(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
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
        _ => {}
    }
}

// Pattern 12: len=18, distinct=13, matches ['0x60a7a8', '0x926c08', '0x92729c']
#[inline(never)]
pub fn jt_p12_n18_d13(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 => { f(acc, 13001); arm_op(acc, 13003); f(acc, 13002); }
        2 => { arm_op(acc, 13008); f(acc, 13010); arm_op(acc, 13011); }
        3 => { f(acc, 13015); f(acc, 13017); arm_op(acc, 13017); }
        4 | 11 | 14 => { f(acc, 13022); arm_op(acc, 13024); f(acc, 13023); }
        5 => { arm_op(acc, 13029); f(acc, 13031); arm_op(acc, 13032); }
        6 => { f(acc, 13036); f(acc, 13038); arm_op(acc, 13038); }
        7 => { f(acc, 13043); arm_op(acc, 13045); f(acc, 13044); }
        8 | 9 | 10 => { arm_op(acc, 13050); f(acc, 13052); arm_op(acc, 13053); }
        12 => { f(acc, 13057); f(acc, 13059); arm_op(acc, 13059); }
        13 => { f(acc, 13064); arm_op(acc, 13066); f(acc, 13065); }
        15 => { arm_op(acc, 13071); f(acc, 13073); arm_op(acc, 13074); }
        16 => { f(acc, 13078); f(acc, 13080); arm_op(acc, 13080); }
        17 => { f(acc, 13085); arm_op(acc, 13087); f(acc, 13086); }
        _ => {}
    }
}

// Pattern 13: len=18, distinct=16, matches ['0x60a890', '0x60a8d8', '0x60a920', '0x60a9c0', '0x60aa08', '0x60aa50', '0x60aa98', '0x60aae0', '0x60ab28', '0x60ab70', '0x60abb8', '0x60ac00', '0x60ac48', '0x60acd8', '0x60adf4', '0x926cf0', '0x926d38', '0x926d80', '0x926e20', '0x926e68', '0x926eb0', '0x926ef8', '0x926f40', '0x926f88', '0x926fd0', '0x927018', '0x927060', '0x9270a8', '0x927138', '0x927254', '0x927384', '0x9273cc', '0x927414', '0x9274b4', '0x9274fc', '0x927544', '0x92758c', '0x9275d4', '0x92761c', '0x927664', '0x9276ac', '0x9276f4', '0x92773c', '0x9277cc', '0x9278e8']
#[inline(never)]
pub fn jt_p13_n18_d16(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 => { f(acc, 14001); arm_op(acc, 14003); f(acc, 14002); }
        2 => { arm_op(acc, 14008); f(acc, 14010); arm_op(acc, 14011); }
        3 | 14 => { f(acc, 14015); f(acc, 14017); arm_op(acc, 14017); }
        4 => { f(acc, 14022); arm_op(acc, 14024); f(acc, 14023); }
        5 => { arm_op(acc, 14029); f(acc, 14031); arm_op(acc, 14032); }
        6 => { f(acc, 14036); f(acc, 14038); arm_op(acc, 14038); }
        7 => { f(acc, 14043); arm_op(acc, 14045); f(acc, 14044); }
        8 => { arm_op(acc, 14050); f(acc, 14052); arm_op(acc, 14053); }
        9 => { f(acc, 14057); f(acc, 14059); arm_op(acc, 14059); }
        10 => { f(acc, 14064); arm_op(acc, 14066); f(acc, 14065); }
        11 => { arm_op(acc, 14071); f(acc, 14073); arm_op(acc, 14074); }
        12 => { f(acc, 14078); f(acc, 14080); arm_op(acc, 14080); }
        13 => { f(acc, 14085); arm_op(acc, 14087); f(acc, 14086); }
        15 => { arm_op(acc, 14092); f(acc, 14094); arm_op(acc, 14095); }
        16 => { f(acc, 14099); f(acc, 14101); arm_op(acc, 14101); }
        17 => { f(acc, 14106); arm_op(acc, 14108); f(acc, 14107); }
        _ => {}
    }
}

// Pattern 14: len=18, distinct=17, matches ['0x60a800', '0x60a978', '0x60ac90', '0x926c60', '0x926dd8', '0x9270f0', '0x9272f4', '0x92746c', '0x927784']
#[inline(never)]
pub fn jt_p14_n18_d17(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 => { f(acc, 15001); arm_op(acc, 15003); f(acc, 15002); }
        2 => { arm_op(acc, 15008); f(acc, 15010); arm_op(acc, 15011); }
        3 => { f(acc, 15015); f(acc, 15017); arm_op(acc, 15017); }
        4 => { f(acc, 15022); arm_op(acc, 15024); f(acc, 15023); }
        5 => { arm_op(acc, 15029); f(acc, 15031); arm_op(acc, 15032); }
        6 => { f(acc, 15036); f(acc, 15038); arm_op(acc, 15038); }
        7 => { f(acc, 15043); arm_op(acc, 15045); f(acc, 15044); }
        8 => { arm_op(acc, 15050); f(acc, 15052); arm_op(acc, 15053); }
        9 => { f(acc, 15057); f(acc, 15059); arm_op(acc, 15059); }
        10 => { f(acc, 15064); arm_op(acc, 15066); f(acc, 15065); }
        11 => { arm_op(acc, 15071); f(acc, 15073); arm_op(acc, 15074); }
        12 => { f(acc, 15078); f(acc, 15080); arm_op(acc, 15080); }
        13 => { f(acc, 15085); arm_op(acc, 15087); f(acc, 15086); }
        14 => { arm_op(acc, 15092); f(acc, 15094); arm_op(acc, 15095); }
        15 => { f(acc, 15099); f(acc, 15101); arm_op(acc, 15101); }
        16 => { f(acc, 15106); arm_op(acc, 15108); f(acc, 15107); }
        17 => { arm_op(acc, 15113); f(acc, 15115); arm_op(acc, 15116); }
        _ => {}
    }
}

// Pattern 15: len=18, distinct=9, matches ['0x56d908', '0x681948', '0x681d14', '0x732328', '0x83d350']
#[inline(never)]
pub fn jt_p15_n18_d9(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 16001); arm_op(acc, 16003); f(acc, 16002); }
        1 => { arm_op(acc, 16008); f(acc, 16010); arm_op(acc, 16011); }
        2 => { f(acc, 16015); f(acc, 16017); arm_op(acc, 16017); }
        3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 => { f(acc, 16022); arm_op(acc, 16024); f(acc, 16023); }
        13 => { arm_op(acc, 16029); f(acc, 16031); arm_op(acc, 16032); }
        14 => { f(acc, 16036); f(acc, 16038); arm_op(acc, 16038); }
        15 => { f(acc, 16043); arm_op(acc, 16045); f(acc, 16044); }
        16 => { arm_op(acc, 16050); f(acc, 16052); arm_op(acc, 16053); }
        17 => { f(acc, 16057); f(acc, 16059); arm_op(acc, 16059); }
        _ => {}
    }
}

// Pattern 16: len=18, distinct=17, matches ['0x60ad20', '0x60adac', '0x927180', '0x92720c', '0x927814', '0x9278a0']
#[inline(never)]
pub fn jt_p16_n18_d17(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 17001); arm_op(acc, 17003); f(acc, 17002); }
        1 => { arm_op(acc, 17008); f(acc, 17010); arm_op(acc, 17011); }
        2 => { f(acc, 17015); f(acc, 17017); arm_op(acc, 17017); }
        3 | 14 => { f(acc, 17022); arm_op(acc, 17024); f(acc, 17023); }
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
        15 => { f(acc, 17099); f(acc, 17101); arm_op(acc, 17101); }
        16 => { f(acc, 17106); arm_op(acc, 17108); f(acc, 17107); }
        17 => { arm_op(acc, 17113); f(acc, 17115); arm_op(acc, 17116); }
        _ => {}
    }
}

// Pattern 17: len=18, distinct=18, matches ['0x60a848', '0x926ca8', '0x92733c']
#[inline(never)]
pub fn jt_p17_n18_d18(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 18001); arm_op(acc, 18003); f(acc, 18002); }
        1 => { arm_op(acc, 18008); f(acc, 18010); arm_op(acc, 18011); }
        2 => { f(acc, 18015); f(acc, 18017); arm_op(acc, 18017); }
        3 => { f(acc, 18022); arm_op(acc, 18024); f(acc, 18023); }
        4 => { arm_op(acc, 18029); f(acc, 18031); arm_op(acc, 18032); }
        5 => { f(acc, 18036); f(acc, 18038); arm_op(acc, 18038); }
        6 => { f(acc, 18043); arm_op(acc, 18045); f(acc, 18044); }
        7 => { arm_op(acc, 18050); f(acc, 18052); arm_op(acc, 18053); }
        8 => { f(acc, 18057); f(acc, 18059); arm_op(acc, 18059); }
        9 => { f(acc, 18064); arm_op(acc, 18066); f(acc, 18065); }
        10 => { arm_op(acc, 18071); f(acc, 18073); arm_op(acc, 18074); }
        11 => { f(acc, 18078); f(acc, 18080); arm_op(acc, 18080); }
        12 => { f(acc, 18085); arm_op(acc, 18087); f(acc, 18086); }
        13 => { arm_op(acc, 18092); f(acc, 18094); arm_op(acc, 18095); }
        14 => { f(acc, 18099); f(acc, 18101); arm_op(acc, 18101); }
        15 => { f(acc, 18106); arm_op(acc, 18108); f(acc, 18107); }
        16 => { arm_op(acc, 18113); f(acc, 18115); arm_op(acc, 18116); }
        17 => { f(acc, 18120); f(acc, 18122); arm_op(acc, 18122); }
        _ => {}
    }
}

// Pattern 18: len=21, distinct=5, matches ['0x7c0208']
#[inline(never)]
pub fn jt_p18_n21_d5(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 19001); arm_op(acc, 19003); f(acc, 19002); }
        1 | 2 | 3 | 4 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 19 => { arm_op(acc, 19008); f(acc, 19010); arm_op(acc, 19011); }
        8 => { f(acc, 19015); f(acc, 19017); arm_op(acc, 19017); }
        18 => { f(acc, 19022); arm_op(acc, 19024); f(acc, 19023); }
        20 => { arm_op(acc, 19029); f(acc, 19031); arm_op(acc, 19032); }
        _ => {}
    }
}

// Pattern 19: len=22, distinct=22, matches ['0x7c11d4']
#[inline(never)]
pub fn jt_p19_n22_d22(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 20001); arm_op(acc, 20003); f(acc, 20002); }
        1 => { arm_op(acc, 20008); f(acc, 20010); arm_op(acc, 20011); }
        2 => { f(acc, 20015); f(acc, 20017); arm_op(acc, 20017); }
        3 => { f(acc, 20022); arm_op(acc, 20024); f(acc, 20023); }
        4 => { arm_op(acc, 20029); f(acc, 20031); arm_op(acc, 20032); }
        5 => { f(acc, 20036); f(acc, 20038); arm_op(acc, 20038); }
        6 => { f(acc, 20043); arm_op(acc, 20045); f(acc, 20044); }
        7 => { arm_op(acc, 20050); f(acc, 20052); arm_op(acc, 20053); }
        8 => { f(acc, 20057); f(acc, 20059); arm_op(acc, 20059); }
        9 => { f(acc, 20064); arm_op(acc, 20066); f(acc, 20065); }
        10 => { arm_op(acc, 20071); f(acc, 20073); arm_op(acc, 20074); }
        11 => { f(acc, 20078); f(acc, 20080); arm_op(acc, 20080); }
        12 => { f(acc, 20085); arm_op(acc, 20087); f(acc, 20086); }
        13 => { arm_op(acc, 20092); f(acc, 20094); arm_op(acc, 20095); }
        14 => { f(acc, 20099); f(acc, 20101); arm_op(acc, 20101); }
        15 => { f(acc, 20106); arm_op(acc, 20108); f(acc, 20107); }
        16 => { arm_op(acc, 20113); f(acc, 20115); arm_op(acc, 20116); }
        17 => { f(acc, 20120); f(acc, 20122); arm_op(acc, 20122); }
        18 => { f(acc, 20127); arm_op(acc, 20129); f(acc, 20128); }
        19 => { arm_op(acc, 20134); f(acc, 20136); arm_op(acc, 20137); }
        20 => { f(acc, 20141); f(acc, 20143); arm_op(acc, 20143); }
        21 => { f(acc, 20148); arm_op(acc, 20150); f(acc, 20149); }
        _ => {}
    }
}

// Pattern 20: len=23, distinct=23, matches ['0x56dcd4', '0x5d19a8', '0x7326f4', '0x7c09fc', '0x83d71c']
#[inline(never)]
pub fn jt_p20_n23_d23(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 21001); arm_op(acc, 21003); f(acc, 21002); }
        1 => { arm_op(acc, 21008); f(acc, 21010); arm_op(acc, 21011); }
        2 => { f(acc, 21015); f(acc, 21017); arm_op(acc, 21017); }
        3 => { f(acc, 21022); arm_op(acc, 21024); f(acc, 21023); }
        4 => { arm_op(acc, 21029); f(acc, 21031); arm_op(acc, 21032); }
        5 => { f(acc, 21036); f(acc, 21038); arm_op(acc, 21038); }
        6 => { f(acc, 21043); arm_op(acc, 21045); f(acc, 21044); }
        7 => { arm_op(acc, 21050); f(acc, 21052); arm_op(acc, 21053); }
        8 => { f(acc, 21057); f(acc, 21059); arm_op(acc, 21059); }
        9 => { f(acc, 21064); arm_op(acc, 21066); f(acc, 21065); }
        10 => { arm_op(acc, 21071); f(acc, 21073); arm_op(acc, 21074); }
        11 => { f(acc, 21078); f(acc, 21080); arm_op(acc, 21080); }
        12 => { f(acc, 21085); arm_op(acc, 21087); f(acc, 21086); }
        13 => { arm_op(acc, 21092); f(acc, 21094); arm_op(acc, 21095); }
        14 => { f(acc, 21099); f(acc, 21101); arm_op(acc, 21101); }
        15 => { f(acc, 21106); arm_op(acc, 21108); f(acc, 21107); }
        16 => { arm_op(acc, 21113); f(acc, 21115); arm_op(acc, 21116); }
        17 => { f(acc, 21120); f(acc, 21122); arm_op(acc, 21122); }
        18 => { f(acc, 21127); arm_op(acc, 21129); f(acc, 21128); }
        19 => { arm_op(acc, 21134); f(acc, 21136); arm_op(acc, 21137); }
        20 => { f(acc, 21141); f(acc, 21143); arm_op(acc, 21143); }
        21 => { f(acc, 21148); arm_op(acc, 21150); f(acc, 21149); }
        22 => { arm_op(acc, 21155); f(acc, 21157); arm_op(acc, 21158); }
        _ => {}
    }
}

// Pattern 21: len=60, distinct=60, matches ['0x7becd4']
#[inline(never)]
pub fn jt_p21_n60_d60(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 22001); arm_op(acc, 22003); f(acc, 22002); }
        1 => { arm_op(acc, 22008); f(acc, 22010); arm_op(acc, 22011); }
        2 => { f(acc, 22015); f(acc, 22017); arm_op(acc, 22017); }
        3 => { f(acc, 22022); arm_op(acc, 22024); f(acc, 22023); }
        4 => { arm_op(acc, 22029); f(acc, 22031); arm_op(acc, 22032); }
        5 => { f(acc, 22036); f(acc, 22038); arm_op(acc, 22038); }
        6 => { f(acc, 22043); arm_op(acc, 22045); f(acc, 22044); }
        7 => { arm_op(acc, 22050); f(acc, 22052); arm_op(acc, 22053); }
        8 => { f(acc, 22057); f(acc, 22059); arm_op(acc, 22059); }
        9 => { f(acc, 22064); arm_op(acc, 22066); f(acc, 22065); }
        10 => { arm_op(acc, 22071); f(acc, 22073); arm_op(acc, 22074); }
        11 => { f(acc, 22078); f(acc, 22080); arm_op(acc, 22080); }
        12 => { f(acc, 22085); arm_op(acc, 22087); f(acc, 22086); }
        13 => { arm_op(acc, 22092); f(acc, 22094); arm_op(acc, 22095); }
        14 => { f(acc, 22099); f(acc, 22101); arm_op(acc, 22101); }
        15 => { f(acc, 22106); arm_op(acc, 22108); f(acc, 22107); }
        16 => { arm_op(acc, 22113); f(acc, 22115); arm_op(acc, 22116); }
        17 => { f(acc, 22120); f(acc, 22122); arm_op(acc, 22122); }
        18 => { f(acc, 22127); arm_op(acc, 22129); f(acc, 22128); }
        19 => { arm_op(acc, 22134); f(acc, 22136); arm_op(acc, 22137); }
        20 => { f(acc, 22141); f(acc, 22143); arm_op(acc, 22143); }
        21 => { f(acc, 22148); arm_op(acc, 22150); f(acc, 22149); }
        22 => { arm_op(acc, 22155); f(acc, 22157); arm_op(acc, 22158); }
        23 => { f(acc, 22162); f(acc, 22164); arm_op(acc, 22164); }
        24 => { f(acc, 22169); arm_op(acc, 22171); f(acc, 22170); }
        25 => { arm_op(acc, 22176); f(acc, 22178); arm_op(acc, 22179); }
        26 => { f(acc, 22183); f(acc, 22185); arm_op(acc, 22185); }
        27 => { f(acc, 22190); arm_op(acc, 22192); f(acc, 22191); }
        28 => { arm_op(acc, 22197); f(acc, 22199); arm_op(acc, 22200); }
        29 => { f(acc, 22204); f(acc, 22206); arm_op(acc, 22206); }
        30 => { f(acc, 22211); arm_op(acc, 22213); f(acc, 22212); }
        31 => { arm_op(acc, 22218); f(acc, 22220); arm_op(acc, 22221); }
        32 => { f(acc, 22225); f(acc, 22227); arm_op(acc, 22227); }
        33 => { f(acc, 22232); arm_op(acc, 22234); f(acc, 22233); }
        34 => { arm_op(acc, 22239); f(acc, 22241); arm_op(acc, 22242); }
        35 => { f(acc, 22246); f(acc, 22248); arm_op(acc, 22248); }
        36 => { f(acc, 22253); arm_op(acc, 22255); f(acc, 22254); }
        37 => { arm_op(acc, 22260); f(acc, 22262); arm_op(acc, 22263); }
        38 => { f(acc, 22267); f(acc, 22269); arm_op(acc, 22269); }
        39 => { f(acc, 22274); arm_op(acc, 22276); f(acc, 22275); }
        40 => { arm_op(acc, 22281); f(acc, 22283); arm_op(acc, 22284); }
        41 => { f(acc, 22288); f(acc, 22290); arm_op(acc, 22290); }
        42 => { f(acc, 22295); arm_op(acc, 22297); f(acc, 22296); }
        43 => { arm_op(acc, 22302); f(acc, 22304); arm_op(acc, 22305); }
        44 => { f(acc, 22309); f(acc, 22311); arm_op(acc, 22311); }
        45 => { f(acc, 22316); arm_op(acc, 22318); f(acc, 22317); }
        46 => { arm_op(acc, 22323); f(acc, 22325); arm_op(acc, 22326); }
        47 => { f(acc, 22330); f(acc, 22332); arm_op(acc, 22332); }
        48 => { f(acc, 22337); arm_op(acc, 22339); f(acc, 22338); }
        49 => { arm_op(acc, 22344); f(acc, 22346); arm_op(acc, 22347); }
        50 => { f(acc, 22351); f(acc, 22353); arm_op(acc, 22353); }
        51 => { f(acc, 22358); arm_op(acc, 22360); f(acc, 22359); }
        52 => { arm_op(acc, 22365); f(acc, 22367); arm_op(acc, 22368); }
        53 => { f(acc, 22372); f(acc, 22374); arm_op(acc, 22374); }
        54 => { f(acc, 22379); arm_op(acc, 22381); f(acc, 22380); }
        55 => { arm_op(acc, 22386); f(acc, 22388); arm_op(acc, 22389); }
        56 => { f(acc, 22393); f(acc, 22395); arm_op(acc, 22395); }
        57 => { f(acc, 22400); arm_op(acc, 22402); f(acc, 22401); }
        58 => { arm_op(acc, 22407); f(acc, 22409); arm_op(acc, 22410); }
        59 => { f(acc, 22414); f(acc, 22416); arm_op(acc, 22416); }
        _ => {}
    }
}

// Pattern 22: len=114, distinct=95, matches ['0x60a558']
#[inline(never)]
pub fn jt_p22_n114_d95(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 23001); arm_op(acc, 23003); f(acc, 23002); }
        1 => { arm_op(acc, 23008); f(acc, 23010); arm_op(acc, 23011); }
        2 => { f(acc, 23015); f(acc, 23017); arm_op(acc, 23017); }
        3 => { f(acc, 23022); arm_op(acc, 23024); f(acc, 23023); }
        4 => { arm_op(acc, 23029); f(acc, 23031); arm_op(acc, 23032); }
        5 => { f(acc, 23036); f(acc, 23038); arm_op(acc, 23038); }
        6 => { f(acc, 23043); arm_op(acc, 23045); f(acc, 23044); }
        7 => { arm_op(acc, 23050); f(acc, 23052); arm_op(acc, 23053); }
        8 => { f(acc, 23057); f(acc, 23059); arm_op(acc, 23059); }
        9 | 23 | 29 | 47 | 49 | 53 | 56 | 57 | 62 | 63 | 69 | 73 | 74 | 76 | 78 | 83 | 91 | 103 | 111 | 112 => { f(acc, 23064); arm_op(acc, 23066); f(acc, 23065); }
        10 => { arm_op(acc, 23071); f(acc, 23073); arm_op(acc, 23074); }
        11 => { f(acc, 23078); f(acc, 23080); arm_op(acc, 23080); }
        12 => { f(acc, 23085); arm_op(acc, 23087); f(acc, 23086); }
        13 => { arm_op(acc, 23092); f(acc, 23094); arm_op(acc, 23095); }
        14 => { f(acc, 23099); f(acc, 23101); arm_op(acc, 23101); }
        15 => { f(acc, 23106); arm_op(acc, 23108); f(acc, 23107); }
        16 => { arm_op(acc, 23113); f(acc, 23115); arm_op(acc, 23116); }
        17 => { f(acc, 23120); f(acc, 23122); arm_op(acc, 23122); }
        18 => { f(acc, 23127); arm_op(acc, 23129); f(acc, 23128); }
        19 => { arm_op(acc, 23134); f(acc, 23136); arm_op(acc, 23137); }
        20 => { f(acc, 23141); f(acc, 23143); arm_op(acc, 23143); }
        21 => { f(acc, 23148); arm_op(acc, 23150); f(acc, 23149); }
        22 => { arm_op(acc, 23155); f(acc, 23157); arm_op(acc, 23158); }
        24 => { f(acc, 23162); f(acc, 23164); arm_op(acc, 23164); }
        25 => { f(acc, 23169); arm_op(acc, 23171); f(acc, 23170); }
        26 => { arm_op(acc, 23176); f(acc, 23178); arm_op(acc, 23179); }
        27 => { f(acc, 23183); f(acc, 23185); arm_op(acc, 23185); }
        28 => { f(acc, 23190); arm_op(acc, 23192); f(acc, 23191); }
        30 => { arm_op(acc, 23197); f(acc, 23199); arm_op(acc, 23200); }
        31 => { f(acc, 23204); f(acc, 23206); arm_op(acc, 23206); }
        32 => { f(acc, 23211); arm_op(acc, 23213); f(acc, 23212); }
        33 => { arm_op(acc, 23218); f(acc, 23220); arm_op(acc, 23221); }
        34 => { f(acc, 23225); f(acc, 23227); arm_op(acc, 23227); }
        35 => { f(acc, 23232); arm_op(acc, 23234); f(acc, 23233); }
        36 => { arm_op(acc, 23239); f(acc, 23241); arm_op(acc, 23242); }
        37 => { f(acc, 23246); f(acc, 23248); arm_op(acc, 23248); }
        38 => { f(acc, 23253); arm_op(acc, 23255); f(acc, 23254); }
        39 => { arm_op(acc, 23260); f(acc, 23262); arm_op(acc, 23263); }
        40 => { f(acc, 23267); f(acc, 23269); arm_op(acc, 23269); }
        41 => { f(acc, 23274); arm_op(acc, 23276); f(acc, 23275); }
        42 => { arm_op(acc, 23281); f(acc, 23283); arm_op(acc, 23284); }
        43 => { f(acc, 23288); f(acc, 23290); arm_op(acc, 23290); }
        44 => { f(acc, 23295); arm_op(acc, 23297); f(acc, 23296); }
        45 => { arm_op(acc, 23302); f(acc, 23304); arm_op(acc, 23305); }
        46 => { f(acc, 23309); f(acc, 23311); arm_op(acc, 23311); }
        48 => { f(acc, 23316); arm_op(acc, 23318); f(acc, 23317); }
        50 => { arm_op(acc, 23323); f(acc, 23325); arm_op(acc, 23326); }
        51 => { f(acc, 23330); f(acc, 23332); arm_op(acc, 23332); }
        52 => { f(acc, 23337); arm_op(acc, 23339); f(acc, 23338); }
        54 => { arm_op(acc, 23344); f(acc, 23346); arm_op(acc, 23347); }
        55 => { f(acc, 23351); f(acc, 23353); arm_op(acc, 23353); }
        58 => { f(acc, 23358); arm_op(acc, 23360); f(acc, 23359); }
        59 => { arm_op(acc, 23365); f(acc, 23367); arm_op(acc, 23368); }
        60 => { f(acc, 23372); f(acc, 23374); arm_op(acc, 23374); }
        61 => { f(acc, 23379); arm_op(acc, 23381); f(acc, 23380); }
        64 => { arm_op(acc, 23386); f(acc, 23388); arm_op(acc, 23389); }
        65 => { f(acc, 23393); f(acc, 23395); arm_op(acc, 23395); }
        66 => { f(acc, 23400); arm_op(acc, 23402); f(acc, 23401); }
        67 => { arm_op(acc, 23407); f(acc, 23409); arm_op(acc, 23410); }
        68 => { f(acc, 23414); f(acc, 23416); arm_op(acc, 23416); }
        70 => { f(acc, 23421); arm_op(acc, 23423); f(acc, 23422); }
        71 => { arm_op(acc, 23428); f(acc, 23430); arm_op(acc, 23431); }
        72 => { f(acc, 23435); f(acc, 23437); arm_op(acc, 23437); }
        75 => { f(acc, 23442); arm_op(acc, 23444); f(acc, 23443); }
        77 => { arm_op(acc, 23449); f(acc, 23451); arm_op(acc, 23452); }
        79 => { f(acc, 23456); f(acc, 23458); arm_op(acc, 23458); }
        80 => { f(acc, 23463); arm_op(acc, 23465); f(acc, 23464); }
        81 => { arm_op(acc, 23470); f(acc, 23472); arm_op(acc, 23473); }
        82 => { f(acc, 23477); f(acc, 23479); arm_op(acc, 23479); }
        84 => { f(acc, 23484); arm_op(acc, 23486); f(acc, 23485); }
        85 => { arm_op(acc, 23491); f(acc, 23493); arm_op(acc, 23494); }
        86 => { f(acc, 23498); f(acc, 23500); arm_op(acc, 23500); }
        87 => { f(acc, 23505); arm_op(acc, 23507); f(acc, 23506); }
        88 => { arm_op(acc, 23512); f(acc, 23514); arm_op(acc, 23515); }
        89 => { f(acc, 23519); f(acc, 23521); arm_op(acc, 23521); }
        90 => { f(acc, 23526); arm_op(acc, 23528); f(acc, 23527); }
        92 => { arm_op(acc, 23533); f(acc, 23535); arm_op(acc, 23536); }
        93 => { f(acc, 23540); f(acc, 23542); arm_op(acc, 23542); }
        94 => { f(acc, 23547); arm_op(acc, 23549); f(acc, 23548); }
        95 => { arm_op(acc, 23554); f(acc, 23556); arm_op(acc, 23557); }
        96 => { f(acc, 23561); f(acc, 23563); arm_op(acc, 23563); }
        97 => { f(acc, 23568); arm_op(acc, 23570); f(acc, 23569); }
        98 => { arm_op(acc, 23575); f(acc, 23577); arm_op(acc, 23578); }
        99 => { f(acc, 23582); f(acc, 23584); arm_op(acc, 23584); }
        100 => { f(acc, 23589); arm_op(acc, 23591); f(acc, 23590); }
        101 => { arm_op(acc, 23596); f(acc, 23598); arm_op(acc, 23599); }
        102 => { f(acc, 23603); f(acc, 23605); arm_op(acc, 23605); }
        104 => { f(acc, 23610); arm_op(acc, 23612); f(acc, 23611); }
        105 => { arm_op(acc, 23617); f(acc, 23619); arm_op(acc, 23620); }
        106 => { f(acc, 23624); f(acc, 23626); arm_op(acc, 23626); }
        107 => { f(acc, 23631); arm_op(acc, 23633); f(acc, 23632); }
        108 => { arm_op(acc, 23638); f(acc, 23640); arm_op(acc, 23641); }
        109 => { f(acc, 23645); f(acc, 23647); arm_op(acc, 23647); }
        110 => { f(acc, 23652); arm_op(acc, 23654); f(acc, 23653); }
        113 => { arm_op(acc, 23659); f(acc, 23661); arm_op(acc, 23662); }
        _ => {}
    }
}

// Pattern 23: len=225, distinct=17, matches ['0x56d584', '0x56d950', '0x6815c4', '0x681990', '0x731fa4', '0x732370', '0x83cfcc', '0x83d398']
#[inline(never)]
pub fn jt_p23_n225_d17(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 192 | 194 | 195 | 202 | 203 | 204 | 205 | 206 | 207 | 208 | 209 | 210 | 211 | 224 => { f(acc, 24001); arm_op(acc, 24003); f(acc, 24002); }
        1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37 | 38 | 39 | 40 | 41 | 42 | 43 | 44 | 45 | 46 | 47 | 48 | 49 | 50 | 51 | 52 | 53 | 54 | 55 | 56 | 57 | 58 | 59 | 60 | 61 | 62 | 63 | 64 | 65 | 66 | 67 | 68 | 69 | 70 | 71 | 72 | 73 | 74 | 75 | 76 | 77 | 78 | 79 | 80 | 81 | 82 | 83 | 84 | 85 | 86 | 87 | 88 | 89 | 90 | 91 | 92 | 93 | 94 | 95 | 96 | 97 | 98 | 99 | 100 | 101 | 102 | 103 | 104 | 105 | 106 | 107 | 108 | 109 | 110 | 111 | 112 | 113 | 114 | 115 | 116 | 117 | 118 | 119 | 120 | 121 | 122 | 123 | 124 | 125 | 126 | 127 | 129 | 130 | 131 | 132 | 133 | 134 | 135 | 136 | 137 | 138 | 139 | 140 | 141 | 142 | 143 | 145 | 146 | 147 | 148 | 149 | 150 | 151 | 152 | 153 | 154 | 155 | 156 | 157 | 158 | 159 | 161 | 162 | 163 | 164 | 165 | 166 | 167 | 168 | 169 | 170 | 171 | 172 | 173 | 174 | 175 | 176 | 177 | 178 | 179 | 180 | 181 | 182 | 183 | 184 | 185 | 186 | 187 | 188 | 189 | 190 | 191 => { arm_op(acc, 24008); f(acc, 24010); arm_op(acc, 24011); }
        128 => { f(acc, 24015); f(acc, 24017); arm_op(acc, 24017); }
        144 => { f(acc, 24022); arm_op(acc, 24024); f(acc, 24023); }
        160 => { arm_op(acc, 24029); f(acc, 24031); arm_op(acc, 24032); }
        193 => { f(acc, 24036); f(acc, 24038); arm_op(acc, 24038); }
        196 => { f(acc, 24043); arm_op(acc, 24045); f(acc, 24044); }
        197 => { arm_op(acc, 24050); f(acc, 24052); arm_op(acc, 24053); }
        198 => { f(acc, 24057); f(acc, 24059); arm_op(acc, 24059); }
        199 | 200 | 201 | 212 | 213 | 214 | 215 | 216 => { f(acc, 24064); arm_op(acc, 24066); f(acc, 24065); }
        217 => { arm_op(acc, 24071); f(acc, 24073); arm_op(acc, 24074); }
        218 => { f(acc, 24078); f(acc, 24080); arm_op(acc, 24080); }
        219 => { f(acc, 24085); arm_op(acc, 24087); f(acc, 24086); }
        220 => { arm_op(acc, 24092); f(acc, 24094); arm_op(acc, 24095); }
        221 => { f(acc, 24099); f(acc, 24101); arm_op(acc, 24101); }
        222 => { f(acc, 24106); arm_op(acc, 24108); f(acc, 24107); }
        223 => { arm_op(acc, 24113); f(acc, 24115); arm_op(acc, 24116); }
        _ => {}
    }
}

// ============================================================================
// 5. .data.rel.ro registrable objects
// ============================================================================

pub static STR_SLICE_9: &'static str = "template:";

pub trait OneMethod { fn invoke(&self) -> usize; }
#[derive(Copy, Clone)] pub struct ZstS0A1;
pub struct DropS112A16 { pub pad: [u128; 5], pub buf: Vec<u8> }

impl OneMethod for ZstS0A1 { #[inline(never)] fn invoke(&self) -> usize { 0 } }
impl OneMethod for DropS112A16 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }

const _: () = assert!(core::mem::size_of::<ZstS0A1>() == 0 && core::mem::align_of::<ZstS0A1>() == 1);
const _: () = assert!(core::mem::size_of::<DropS112A16>() == 112 && core::mem::align_of::<DropS112A16>() == 16);

#[inline(never)] pub fn unsize_one_zst(x: &ZstS0A1) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_one_s112(x: &DropS112A16) -> &dyn OneMethod { x }

// ============================================================================
// 6. Rule-4 pointer-only .data.rel.ro shapes (audited in records.json, excluded from shard)
// ============================================================================

#[repr(C)]
pub struct BytesVtableShape {
    pub clone_fn: fn(usize) -> usize,
    pub to_vec_fn: fn(usize) -> usize,
    pub to_mut_fn: fn(usize) -> usize,
    pub is_unique_fn: fn(usize) -> bool,
    pub drop_fn: fn(usize),
}
#[inline(never)] fn bv_clone(x: usize) -> usize { x.wrapping_add(1) }
#[inline(never)] fn bv_to_vec(x: usize) -> usize { x.wrapping_add(2) }
#[inline(never)] fn bv_to_mut(x: usize) -> usize { x.wrapping_add(3) }
#[inline(never)] fn bv_is_unique(x: usize) -> bool { x == 1 }
#[inline(never)] fn bv_drop(x: usize) { let _ = x; }
pub static BYTES_VTABLE_SHAPE: BytesVtableShape = BytesVtableShape {
    clone_fn: bv_clone, to_vec_fn: bv_to_vec, to_mut_fn: bv_to_mut,
    is_unique_fn: bv_is_unique, drop_fn: bv_drop,
};

static PTR_ANCHOR: u8 = 0x41;
pub static TIER_PTR_TABLE_4: [&'static u8; 4] = [
    &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR,
];

#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    let mut s = String::new();
    let _ = fmt_01(&1, &mut s);
    let _ = fmt_02(&1, &mut s);
    let _ = fmt_03(&1, &1, &1, &mut s);
    let _ = fmt_04(&1, &mut s);
    acc = acc
        .wrapping_add(F64_PAIR_035_005[0].to_bits())
        .wrapping_add(F64_PAIR_DAY_WEEK[0].to_bits())
        .wrapping_add(U64_PAIR_152[0])
        .wrapping_add(U64_PAIR_304[0])
        .wrapping_add(U64_PAIR_0_44[1])
        .wrapping_add(F64_PAIR_100_1M[0].to_bits())
        .wrapping_add(F64_PAIR_003_007[0].to_bits())
        .wrapping_add(F64_PAIR_MIN_MONTH[0].to_bits())
        .wrapping_add(U64_QUAD_DEAD[3])
        .wrapping_add(F64_365_25.to_bits())
        .wrapping_add(F64_NEG_8_5E_5.to_bits())
        .wrapping_add(F64_1E14.to_bits())
        .wrapping_add(F64_120.to_bits())
        .wrapping_add(F64_1E10.to_bits())
        .wrapping_add(F64_15811200.to_bits())
        .wrapping_add(H160_ADDR_A150[0] as u64)
        .wrapping_add(H160_ADDR_DFC2[0] as u64)
        .wrapping_add(H160_ADDR_BB[0] as u64)
        .wrapping_add(H160_ADDR_FF[0] as u64)
        .wrapping_add(H160_ADDR_ZERO[0] as u64)
        .wrapping_add(H160_ADDR_SYS7[19] as u64)
        .wrapping_add(H160_ADDR_DEAD[18] as u64)
        .wrapping_add(CONST_STRUCT_112[0] as u64)
        .wrapping_add(U64_OFFSET_TABLE_5[0])
        .wrapping_add(NAIVE_DATETIME_UNIX_EPOCH[0] as u64)
        .wrapping_add(rel_lut_tier_4(TierKind::A, 0))
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(STR_SLICE_9.len() as u64)
        .wrapping_add((BYTES_VTABLE_SHAPE.clone_fn)(1) as u64)
        .wrapping_add(*TIER_PTR_TABLE_4[0] as u64);
    let _: Arguments<'_> = format_args!("{acc}");
    acc as usize
}
