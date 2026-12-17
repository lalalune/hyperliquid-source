#![forbid(unsafe_code)]

use std::hint::black_box;

#[repr(u16)]
#[derive(Debug, PartialEq, Eq)]
pub enum DispatchError {
    V0 = 0,
    Err156 = 0x0156,
    TooLong = 0x0158,
    Other([u128; 6]) = 417,
}

#[repr(transparent)]
pub struct Unval<T>(pub T);

impl Unval<String> {
    pub fn validate(&self) -> Result<&String, DispatchError> {
        let _keep_in_ext = String::new();
        if self.0.len() <= 100 {
            Ok(&self.0)
        } else {
            Err(DispatchError::TooLong)
        }
    }
}

#[repr(C)]
pub struct PerpDex {
    pub _pad0: [u8; 0x50],
    pub token_50: u64,
    pub _pad1: [u8; 0x4b8],
}

#[repr(C)]
pub struct PerpDexs {
    pub _pad: [u8; 0x20],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Perp(pub usize);

impl PerpDexs {
    #[inline(never)]
    pub fn get_by_name(&self, name: &str) -> Result<&PerpDex, DispatchError> {
        if black_box(false) {
            panic!();
        }
        black_box((self, name));
        Err(DispatchError::Err156)
    }
}

#[inline(never)]
pub fn parse_perp(s: &str, dex: &PerpDex) -> Result<Perp, DispatchError> {
    if black_box(false) {
        panic!();
    }
    black_box((s, dex));
    Err(DispatchError::Err156)
}
