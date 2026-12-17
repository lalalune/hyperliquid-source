#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;

pub const MAX_DEX_NAME_LEN: usize = 100;

/// Clean-room reconstruction of node #115's 0x510-byte `PerpDex` entry layout.
/// `opt_name` sits at `+0x378` (niche `0x8000_0000_0000_0000` for `None` = native dex 0),
/// and the four scalar limit fields sit at `+0x470`, `+0x478`, `+0x480`, `+0x498`.
#[repr(C)]
pub struct PerpDex {
    pub _pad0: [u8; 0x378],
    pub opt_name: Option<String>,
    pub _pad1: [u8; 0xe0],
    pub f470: u64,
    pub f478: u64,
    pub f480: u64,
    pub f488_pair: (u64, u64),
    pub f498: u64,
    pub _pad2: [u8; 0x70],
}

impl PerpDex {
    pub fn new(opt_name: Option<String>) -> Self {
        Self {
            _pad0: [0u8; 0x378],
            opt_name,
            _pad1: [0u8; 0xe0],
            f470: 0,
            f478: 0,
            f480: 0,
            f488_pair: (0, 0),
            f498: 0,
            _pad2: [0u8; 0x70],
        }
    }
}

#[repr(C)]
pub struct PerpDexs(pub Vec<PerpDex>);

/// Clean-room reconstruction of `Exchange<A>` for both `NoopAux = ()` (`perp_dexs` at `+0x7c0`,
/// global limits at `+0x41a8..+0x41d0`) and `LiveAux = [u8; 0xb70]` (`perp_dexs` at `+0x1330`,
/// global limits at `+0x4d18..+0x4d40`).
#[repr(C)]
pub struct Exchange<A> {
    pub _aux: A,
    pub _pad0: [u8; 0x7c0],
    pub perp_dexs: PerpDexs,
    pub _pad1: [u8; 0x39d0],
    pub f41a8: u64,
    pub f41b0: u64,
    pub f41b8: u64,
    pub f41c0_pair: (u64, u64),
    pub f41d0: u64,
}

/// Clean-room 112-byte (`0x70`, align 16) `#[repr(u16)]` dispatch error carrying
/// node #115's exact discriminants: `0x156` (native dex rejected), `0x158` (name > 100 B),
/// and `0x1a2` (`418`, `Result::Ok` niche).
#[repr(u16)]
#[derive(Debug)]
pub enum DispatchError {
    First = 0,
    Err156 = 0x156,
    ErrDrop(String) = 0x157,
    TooLong = 0x158,
    Other([u128; 6]) = 417,
}

pub struct Unval<T>(pub T);

impl Unval<String> {
    pub fn validate(self) -> Result<String, DispatchError> {
        if self.0.len() > MAX_DEX_NAME_LEN {
            Err(DispatchError::TooLong)
        } else {
            Ok(self.0)
        }
    }
}

impl PerpDexs {
    #[inline(never)]
    pub fn get_mut_by_name(&mut self, name: &str) -> Result<&mut PerpDex, DispatchError> {
        if black_box(false) {
            panic!("opaque unwind barrier");
        }
        let found_idx = self
            .0
            .iter()
            .position(|p| p.opt_name.as_deref() == Some(name));
        if let Some(i) = found_idx {
            Ok(&mut self.0[i])
        } else if name == "__native__" && !self.0.is_empty() {
            Ok(&mut self.0[0])
        } else {
            Err(DispatchError::Err156)
        }
    }
}
