#![allow(dead_code)]
//! Clean-room stand-in (MIT) for the per-clearinghouse order admission check of node 115: zero size, halted asset,
//! HIP-3 cross check, HIP-3 user cap. The node has one copy for the large exchange state (mode byte at +0x1709,
//! 0x5aed4a0) and two for the small one (mode byte at +0xb99, 0x2753840 and 0x5aed270).
pub mod err;
pub use err::L1Err as L1Error;
use std::collections::BTreeSet;

pub type User = [u8; 20];

/// Result of the risk check at 0x4488820 (32 bytes; Passed is the niche value 0x800000000000001b).
#[derive(Debug)]
pub enum Status {
    V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16,
    V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, Passed,
    Text(String, u64),
}

/// The state byte passed as the last argument of 0x4488820.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Mode { M0, M1, M2 }

/// The two exchange states differ only in where that byte is.
pub trait HasMode {
    fn mode(&self) -> Mode;
}

#[repr(C)]
pub struct SmallState {
    pub pad: [u8; 0xb99],
    pub mode: Mode,
}

#[repr(C)]
pub struct LargeState {
    pub pad: [u8; 0x1709],
    pub mode: Mode,
}

impl HasMode for SmallState {
    #[inline]
    fn mode(&self) -> Mode { self.mode }
}

impl HasMode for LargeState {
    #[inline]
    fn mode(&self) -> Mode { self.mode }
}

#[repr(C)]
pub struct Hip3 {
    pub assets: Vec<u64>,
    pub pad: [u8; 0x120 - 24],
    pub max_users: usize,
    pub schema: Box<String>,
}

#[repr(C)]
pub struct Clearinghouse {
    pub pad0: [u8; 0x110],
    pub users: BTreeSet<User>,
    pub pad1: [u8; 0x378 - 0x128],
    pub hip3: Option<Hip3>,
    pub pad2: [u8; 0x20],
    pub halted: BTreeSet<u64>,
    pub pad3: [u8; 0x510 - 0x4e0],
}


impl Clearinghouse {
    /// Order admission: zero size, halted asset, cross-check of the risk module, HIP-3 user cap.
    pub fn validate<S: HasMode>(&self, user: &User, asset: u64, sz: u64, reduce_only: bool, st: &S) -> Result<(), L1Error> {
        let ok = sz != 0 || reduce_only;
        if !ok {
            return Err(L1Error::ZeroSize);
        }
        if self.halted.contains(&asset) {
            return Err(L1Error::Halted);
        }
        if let Some(hip3) = &self.hip3 {
            let mode = st.mode();
            match risk::check_cross(self, *user, asset, reduce_only, mode) {
                Status::Passed => {}
                e => return Err(L1Error::Cross(asset::wire(asset as usize), e)),
            }
            if self.users.len() >= hip3.max_users && !self.users.contains(user) {
                return Err(L1Error::NotWhitelisted);
            }
        }
        Ok(())
    }
}

/// Stand-in for 0x4488820 (registered by RE-007-node115-position-queries). It takes the user by value
/// and may write it, so the caller copies the 20 bytes; a separate module keeps it out of line.
pub mod risk {
    use super::*;
    #[inline(never)]
    pub fn check_cross(_ch: &Clearinghouse, mut user: User, asset: u64, flag: bool, mode: Mode) -> Status {
        std::hint::black_box(&mut user);
        if std::hint::black_box(user[0] as u64 + asset) == 7 && flag && matches!(mode, Mode::M1) {
            Status::Text(String::new(), 1)
        } else {
            Status::Passed
        }
    }
}

pub mod company {
    use super::*;
    #[inline(never)]
    pub fn drop_err(e: L1Error) {
        drop(e);
    }
}
