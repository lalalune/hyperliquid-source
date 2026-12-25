#![allow(dead_code)]
//! Clean-room stand-in (MIT) for node 115 0x2753840 and its copy 0x5aed270: per-clearinghouse order admission check
//! (zero size, halted asset, HIP-3 cross check, HIP-3 user cap). Issue 3920. Source taken from
//! RE-007-node115-hip3-order-check (0x5aed4a0); only the offset of the mode byte differs (+0xb99 here).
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

/// The byte at state + 0xb99 passed as the last argument of 0x4488820.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Mode { M0, M1, M2 }

#[repr(C)]
pub struct St {
    #[cfg(not(mode_1709))]
    pub pad: [u8; 0xb99],
    /// Control: the offset used by the twin 0x5aed4a0 (RE-007-node115-hip3-order-check).
    #[cfg(mode_1709)]
    pub pad: [u8; 0x1709],
    pub mode: Mode,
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

/// Internal asset id to the u32 shown in errors: main dex as is, HIP-3 assets + 100000, else u32::MAX.
/// The range match (blocks laid out main arm first) gives node's cmp 0x270f / ja once LLVM inlines it.
#[cfg(not(any(plain_wire, old_wire)))]
pub fn wire(asset: u64) -> u32 {
    match asset {
        ..10_000 => asset as u32,
        10_000..99_900_000 => {
            std::hint::cold_path();
            asset as u32 + 100_000
        }
        _ => u32::MAX,
    }
}

/// Control: the earlier if/else spelling (cmp 0x2710 / jae at +473, the former 2-byte miss).
#[cfg(old_wire)]
pub fn wire(asset: u64) -> u32 {
    if asset < 10_000 || asset > 99_899_999 {
        if asset < 10_000 {
            asset as u32
        } else {
            u32::MAX
        }
    } else {
        std::hint::cold_path();
        asset as u32 + 100_000
    }
}

/// Control: the same mapping without the cold hint keeps the add inline (550 B).
#[cfg(plain_wire)]
pub fn wire(asset: u64) -> u32 {
    if asset <= 9_999 {
        asset as u32
    } else if asset <= 99_899_999 {
        (asset + 100_000) as u32
    } else {
        u32::MAX
    }
}

impl Clearinghouse {
    pub fn validate(&self, user: &User, asset: u64, sz: u64, reduce_only: bool, st: &St) -> Result<(), L1Error> {
        #[cfg(not(and_guard))]
        {
            let ok = sz != 0 || reduce_only;
            if !ok {
                return Err(L1Error::ZeroSize);
            }
        }
        // Control: the short-circuit form compiles to xor/sete/test instead of setne/or.
        #[cfg(and_guard)]
        if sz == 0 && !reduce_only {
            return Err(L1Error::ZeroSize);
        }
        if self.halted.contains(&asset) {
            return Err(L1Error::Halted);
        }
        if let Some(hip3) = &self.hip3 {
            let mode = st.mode;
            match risk::check_cross(self, *user, asset, reduce_only, mode) {
                Status::Passed => {}
                #[cfg(not(direct_cross))]
                e => return Err(cross(asset, e)),
                // Control: building the error inline MIR-inlines wire and flips the compare to jae 0x2710.
                #[cfg(direct_cross)]
                e => return Err(L1Error::Cross(wire(asset), e)),
            }
            if self.users.len() >= hip3.max_users && !self.users.contains(user) {
                return Err(L1Error::NotWhitelisted);
            }
        }
        Ok(())
    }
}

fn cross(asset: u64, e: Status) -> L1Error {
    L1Error::Cross(wire(asset), e)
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
