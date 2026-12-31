#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::cell::Cell;
use core::fmt::{self, Arguments};
use std::sync::LazyLock;

// ============================================================================
// 1. node-runtime Rust 1.95.0 format_args! template (0x449f96)
// ============================================================================

#[inline(never)]
pub fn fmt_01(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result {
    s.write_fmt(format_args!("skipping bad file {a0}: {a1}"))
}

// ============================================================================
// 2. Numeric, float, SIMD mask, port-table, and LLVM relative LUT constants
// ============================================================================

pub static F64_PAIR_3_0: [f64; 2] = [3.0, 3.0];
pub static U32_SIMD_C465: [u32; 4] = [0xc465_3600, 0xc465_3600, 0, 0];
pub static U32_SIMD_0101: [u32; 4] = [0x0101_0000, 0, 0, 0];
pub static F64_PAIR_1_0: [f64; 2] = [1.0, 1.0];
pub static U32_SIMD_FFFF: [u32; 4] = [0x0000_ffff, 0xffff_ffff, 0xffff_ffff, 0xffff_ffff];
pub static U8_SPLAT_2_16: [u8; 16] = [2; 16];
pub static U64_SYNC_LENS_4: [u64; 4] = [15, 5, 5, 7];
pub static F64_840: f64 = 840.0;
pub static F64_540: f64 = 540.0;
pub static F64_TRIPLE_1_3_10: [f64; 3] = [1.0, 3.0, 10.0];
pub static F64_TRIPLE_1_2_4: [f64; 3] = [1.0, 2.0, 4.0];
pub static U16_GOSSIP_PORTS_7: [u16; 7] = [4001, 4002, 4003, 4004, 4005, 3998, 3999];

// LLVM relative lookup table (0x606f48 & 0x60fa04: class (0, 1, 2, 3))
static RL_SYNC_0: [u8; 15] = *b"network upgrade";
static RL_SYNC_1: [u8; 5] = *b"fresh";
static RL_SYNC_2: [u8; 5] = *b"stale";
static RL_SYNC_3: [u8; 7] = *b"missing";

#[repr(u8)]
#[derive(Copy, Clone)]
pub enum SyncStatusKind { Upgrade = 0, Fresh = 1, Stale = 2, Missing = 3 }

#[inline(never)]
pub fn rel_lut_sync_4(k: SyncStatusKind) -> &'static [u8] {
    match k {
        SyncStatusKind::Upgrade => &RL_SYNC_0,
        SyncStatusKind::Fresh => &RL_SYNC_1,
        SyncStatusKind::Stale => &RL_SYNC_2,
        SyncStatusKind::Missing => &RL_SYNC_3,
    }
}

// ============================================================================
// 3. String literals
// ============================================================================

pub static RODATA_STRINGS: &[&str] = &[
    "ClientBlock::compute_abci_greeting",
    "ClientBlock::hash_quorum",
    "RocksDb too large",
    "abci_state",
    "abci_stream",
    "allowed",
    "failed to find a peer to connect to, retrying from initial list",
    "forward_client_blocks no more blocks from reader, reconnecting to a new peer",
    "fresh",
    "gossip rpc request handler",
    "gossip rpc status",
    "gossip_rpc",
    "gossip_rpc_blocks",
    "gossip_rpc_requests",
    "got statuses",
    "incorrect rpc response variant",
    "initializing for network upgrade",
    "kv larger than batch limit",
    "missing",
    "network upgrade",
    "node_gossip_priority_config",
    "nv stream execution state",
    "prepared periodic greeting",
    "querying status",
    "received old client block, is peer behind?",
    "rocksdb from tcp stream too large, exiting",
    "stale",
    "unable to find at least 2 valid rpc statuses",
    "unexpected rpc response in query_abci_blocks",
    "validator-publisher/visor",
];

// ============================================================================
// 4. LLVM relative switch jump tables (5 distinct patterns)
// ============================================================================

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

// Pattern 00: len=4, distinct=4, count=108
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

// Pattern 01: len=5, distinct=5, count=26
#[inline(never)]
pub fn jt_p01_n5_d5(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 2001); arm_op(acc, 2003); f(acc, 2002); }
        1 => { arm_op(acc, 2008); f(acc, 2010); arm_op(acc, 2011); }
        2 => { f(acc, 2015); f(acc, 2017); arm_op(acc, 2017); }
        3 => { f(acc, 2022); arm_op(acc, 2024); f(acc, 2023); }
        4 => { arm_op(acc, 2029); f(acc, 2031); arm_op(acc, 2032); }
        _ => {}
    }
}

// Pattern 02: len=6, distinct=6, count=10
#[inline(never)]
pub fn jt_p02_n6_d6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 3001); arm_op(acc, 3003); f(acc, 3002); }
        1 => { arm_op(acc, 3008); f(acc, 3010); arm_op(acc, 3011); }
        2 => { f(acc, 3015); f(acc, 3017); arm_op(acc, 3017); }
        3 => { f(acc, 3022); arm_op(acc, 3024); f(acc, 3023); }
        4 => { arm_op(acc, 3029); f(acc, 3031); arm_op(acc, 3032); }
        5 => { f(acc, 3036); f(acc, 3038); arm_op(acc, 3038); }
        _ => {}
    }
}

// Pattern 03: len=7, distinct=7, count=5
#[inline(never)]
pub fn jt_p03_n7_d7(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 4001); arm_op(acc, 4003); f(acc, 4002); }
        1 => { arm_op(acc, 4008); f(acc, 4010); arm_op(acc, 4011); }
        2 => { f(acc, 4015); f(acc, 4017); arm_op(acc, 4017); }
        3 => { f(acc, 4022); arm_op(acc, 4024); f(acc, 4023); }
        4 => { arm_op(acc, 4029); f(acc, 4031); arm_op(acc, 4032); }
        5 => { f(acc, 4036); f(acc, 4038); arm_op(acc, 4038); }
        6 => { f(acc, 4043); arm_op(acc, 4045); f(acc, 4044); }
        _ => {}
    }
}

// Pattern 04: len=8, distinct=8, count=3
#[inline(never)]
pub fn jt_p04_n8_d8(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 5001); arm_op(acc, 5003); f(acc, 5002); }
        1 => { arm_op(acc, 5008); f(acc, 5010); arm_op(acc, 5011); }
        2 => { f(acc, 5015); f(acc, 5017); arm_op(acc, 5017); }
        3 => { f(acc, 5022); arm_op(acc, 5024); f(acc, 5023); }
        4 => { arm_op(acc, 5029); f(acc, 5031); arm_op(acc, 5032); }
        5 => { f(acc, 5036); f(acc, 5038); arm_op(acc, 5038); }
        6 => { f(acc, 5043); arm_op(acc, 5045); f(acc, 5044); }
        7 => { arm_op(acc, 5050); f(acc, 5052); arm_op(acc, 5053); }
        _ => {}
    }
}

// ============================================================================
// 5. .data.rel.ro registrable objects
// ============================================================================

pub static STR_SLICE_10: &'static str = "abci_state";
pub static STR_SLICE_16: &'static str = "visor_abci_state";
pub static STR_SLICE_27: &'static str = "node_gossip_priority_config";

pub trait OneMethod { fn invoke(&self) -> usize; }
pub trait TwoMethods { fn m0(&self) -> usize; fn m1(&self) -> usize; }

#[derive(Copy, Clone)] pub struct CopyS8A8(pub u64);
pub struct DropS176A8 { pub pad: [u64; 19], pub buf: Vec<u8> }

impl TwoMethods for CopyS8A8 {
    #[inline(never)] fn m0(&self) -> usize { self.0 as usize }
    #[inline(never)] fn m1(&self) -> usize { (self.0 as usize).wrapping_add(1) }
}
impl OneMethod for DropS176A8 {
    #[inline(never)] fn invoke(&self) -> usize { self.buf.len().wrapping_add(self.pad[0] as usize) }
}

const _: () = assert!(core::mem::size_of::<CopyS8A8>() == 8 && core::mem::align_of::<CopyS8A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS176A8>() == 176 && core::mem::align_of::<DropS176A8>() == 8);

#[inline(never)] pub fn unsize_two_s8(x: &CopyS8A8) -> &dyn TwoMethods { x }
#[inline(never)] pub fn unsize_one_s176(x: &DropS176A8) -> &dyn OneMethod { x }

// ============================================================================
// 6. .data registrable objects (16 B & 32 B std::sync::LazyLock)
// ============================================================================

#[inline(never)] fn init_lazy_8() -> [u8; 8] { [0u8; 8] }
#[inline(never)] fn init_lazy_24() -> [u8; 24] { [0u8; 24] }
pub static LAZY_LOCK_16: LazyLock<[u8; 8]> = LazyLock::new(init_lazy_8);
pub static LAZY_LOCK_32: LazyLock<[u8; 24]> = LazyLock::new(init_lazy_24);

// ============================================================================
// 7. Rule-4 pointer-only .data.rel.ro shapes (audited in records.json, excluded from shard)
// ============================================================================

thread_local! {
    pub static RANDOM_STATE_SEED: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}
#[inline(never)] pub fn read_local_key_seed() -> (u64, u64) { RANDOM_STATE_SEED.with(|c| c.get()) }
pub static LOCAL_KEY_INNER: fn() -> (u64, u64) = read_local_key_seed;

#[inline(never)] fn fn_anchor() {}
pub static FN_PTR_TABLE_4: [fn(); 4] = [fn_anchor; 4];
pub static FN_PTR_TABLE_42: [fn(); 42] = [fn_anchor; 42];

static PTR_ANCHOR: u8 = 0x41;
pub static STR_PTR_TABLE_3: [&'static u8; 3] = [&PTR_ANCHOR; 3];
pub static STR_PTR_TABLE_4: [&'static u8; 4] = [&PTR_ANCHOR; 4];

#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    let mut s = String::new();
    let _ = fmt_01(&1, &2, &mut s);
    acc = acc
        .wrapping_add(F64_PAIR_3_0[0].to_bits())
        .wrapping_add(U32_SIMD_C465[0] as u64)
        .wrapping_add(U32_SIMD_0101[0] as u64)
        .wrapping_add(F64_PAIR_1_0[0].to_bits())
        .wrapping_add(U32_SIMD_FFFF[0] as u64)
        .wrapping_add(U8_SPLAT_2_16[0] as u64)
        .wrapping_add(U64_SYNC_LENS_4[0])
        .wrapping_add(F64_840.to_bits())
        .wrapping_add(F64_540.to_bits())
        .wrapping_add(F64_TRIPLE_1_3_10[1].to_bits())
        .wrapping_add(F64_TRIPLE_1_2_4[1].to_bits())
        .wrapping_add(U16_GOSSIP_PORTS_7[0] as u64)
        .wrapping_add(rel_lut_sync_4(SyncStatusKind::Upgrade).len() as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(STR_SLICE_10.len() as u64)
        .wrapping_add(STR_SLICE_16.len() as u64)
        .wrapping_add(STR_SLICE_27.len() as u64)
        .wrapping_add(LAZY_LOCK_16[0] as u64)
        .wrapping_add(LAZY_LOCK_32[0] as u64)
        .wrapping_add((LOCAL_KEY_INNER)().0)
        .wrapping_add(FN_PTR_TABLE_4.len() as u64)
        .wrapping_add(FN_PTR_TABLE_42.len() as u64)
        .wrapping_add(*STR_PTR_TABLE_3[0] as u64)
        .wrapping_add(*STR_PTR_TABLE_4[0] as u64);
    let _: Arguments<'_> = format_args!("{acc}");
    acc as usize
}
