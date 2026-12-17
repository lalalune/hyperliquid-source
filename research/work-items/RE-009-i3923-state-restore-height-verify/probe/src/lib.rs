#![forbid(unsafe_code)]
use anyhow::Result;
use std::hint::black_box;

#[repr(C)]
pub struct FoundCheckpoint {
    pub path: String,
    pub meta: u64,
}

#[repr(C)]
pub struct LoadInner {
    pub a: String,
}

impl Drop for LoadInner {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.a);
    }
}

#[repr(C)]
pub struct LoadContext {
    pub name: String,
    pub inner: LoadInner,
}

#[repr(C)]
pub struct CStaking {
    pub _pad0: [u8; 0x68],
    pub field_68: u64,
    pub _pad1: [u8; 0x150 - 0x70],
}

#[repr(C)]
pub struct SubEd8 {
    pub _pad0: [u8; 0x20],
    pub field_20: u64,
    pub _pad1: [u8; 0x20],
}

#[repr(C)]
pub struct Sub40c0 {
    pub _pad: [u8; 0x208],
}

#[repr(C)]
pub struct AbciState {
    pub _pad0: [u8; 0x10],
    pub field_10: u64,
    pub field_18: u64,
    pub field_20: u64,
    pub height: u64,
    pub field_30: u64,
    pub _pad1: [u8; 0xd88 - 0x38],
    pub c_staking: CStaking,
    pub sub_ed8: SubEd8,
    pub _pad2: [u8; 0x10e8 - 0xf20],
    pub scheduled_freeze: u64,
    pub _pad3: [u8; 0x39b0 - 0x10f0],
    pub field_39b0: u8,
    pub _pad4: [u8; 0x3e28 - 0x39b1],
    pub lhvt_seal: u16,
    pub _pad5: [u8; 0x3ee0 - 0x3e2a],
    pub advt_seal: u16,
    pub _pad6: [u8; 0x40c0 - 0x3ee2],
    pub sub_40c0: Sub40c0,
}

impl Drop for AbciState {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self.height);
    }
}

pub fn init() -> String {
    std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

#[inline(never)]
pub fn load_state_tag1(
    tag: &str,
    found: FoundCheckpoint,
    ctx: LoadContext,
) -> Result<Box<AbciState>> {
    black_box((tag, found, ctx));
    Err(anyhow::anyhow!("stub"))
}

#[inline(never)]
pub fn c_staking_step2(cs: &mut CStaking) {
    black_box(cs);
}

#[inline(never)]
pub fn sub_40c0_step(s: &mut Sub40c0) {
    black_box(s);
}
