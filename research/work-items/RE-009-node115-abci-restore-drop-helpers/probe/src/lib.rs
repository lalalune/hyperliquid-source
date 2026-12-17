#![forbid(unsafe_code)]
//! Opaque ABI models for the restore loader 0x3c12800 and its two drop helpers.
//! Names are local; only sizes, offsets, owned buffers and call forms come from the ELF.
use std::collections::BTreeMap;
use std::hint::black_box;

pub fn init() -> String {
    std::env::current_dir().unwrap().to_string_lossy().into_owned()
}

/// 32-byte checkpoint lookup result. The first word is the niche of `Option`.
pub struct Found {
    pub path: String,
    pub extra: u64,
}

/// Load context passed by reference. 0x3d13a40 frees the buffer at +0/+8 and
/// tail-calls the map release at 0x3932230 with ctx+0x18.
#[repr(C)]
pub struct Context {
    pub name: String,
    pub rest: BTreeMap<String, String>,
}

/// 0x42c8-byte boxed state; only the offsets touched by 0x3c12800 are named.
/// The tail maps stand for the owned fields released by 0x3d14c80.
#[repr(C)]
pub struct State {
    pub head: [u64; 2],
    pub height_10: u64,
    pub counter_18: u64,
    pub saved_20: u64,
    pub persisted_28: u64,
    pub current_30: u64,
    pub pad_38: [u8; 0xd88 - 0x38],
    pub staking_d88: [u64; 13],
    pub staking_df0: u64,
    pub pad_df8: [u8; 0xed8 - 0xdf8],
    pub reset_ed8: [u64; 4],
    pub reset_ef8: u64,
    pub pad_f00: [u8; 0x10e8 - 0xf00],
    pub freeze_10e8: u64,
    pub pad_10f0: [u8; 0x39b0 - 0x10f0],
    pub marker_39b0: u8,
    pub pad_39b1: [u8; 0x3e28 - 0x39b1],
    pub seal_3e28: u16,
    pub pad_3e2a: [u8; 0x3ee0 - 0x3e2a],
    pub seal_3ee0: u16,
    pub pad_3ee2: [u8; 0x40c0 - 0x3ee2],
    pub sub_40c0: [u64; 8],
    pub map_0: BTreeMap<String, String>,
    pub list_0: Vec<String>,
    pub map_1: BTreeMap<String, String>,
    pub list_1: Vec<String>,
    pub map_2: BTreeMap<String, String>,
    pub list_2: Vec<String>,
    pub map_3: BTreeMap<String, String>,
    pub list_3: Vec<String>,
    pub pad_tail: [u8; 0x42c8 - 0x4100 - 8 * 24],
}

#[inline(never)]
pub fn load_state(tag: &str, found: Found, ctx: Context) -> anyhow::Result<Box<State>> {
    black_box((tag, found, ctx));
    Err(anyhow::anyhow!("opaque"))
}

#[inline(never)]
pub fn finish_staking(sub: &mut [u64; 13]) {
    black_box(sub);
}

#[inline(never)]
pub fn reset_40c0(sub: &mut [u64; 8]) {
    black_box(sub);
}
