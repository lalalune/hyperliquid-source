// MIT. Layout probe adapted from RE-007-node115-hip3-order-check/probe/l1/src.
// The external Rust symbol is a static link requirement. No risk stub is run.
#[repr(u16)]
pub enum L1Error {
    Space([u128; 6]) = 0,
    ZeroSize = 0x62,
    Halted = 0x75,
    Cross(u32, Status) = 0xc8,
    NotWhitelisted = 0x177,
    Last = 0x1a1,
}
extern "Rust" {
    fn check_cross(ch: &Clearinghouse, user: User, asset: u64, flag: bool, mode: Mode) -> Status;
}

use std::collections::BTreeSet;

pub type User = [u8; 20];

/// Result of the risk check at 0x4488820 (32 bytes; Passed is the niche value 0x800000000000001b).
#[derive(Debug)]
pub enum Status {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    Passed,
    Text(String, u64),
}

/// The byte at state + 0x1709 passed as the last argument of 0x4488820.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Mode {
    M0,
    M1,
    M2,
}

#[repr(C)]
pub struct St {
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

fn wire(asset: u64) -> u32 {
    if asset < 10_000 {
        asset as u32
    } else if asset > 99_899_999 {
        u32::MAX
    } else {
        std::hint::cold_path();
        (asset + 100_000) as u32
    }
}

impl Clearinghouse {
    /// Safety: check_cross must implement the declared Rust ABI and return a valid Status.
    #[no_mangle]
    pub unsafe fn admit(
        &self,
        user: &User,
        asset: u64,
        sz: u64,
        reduce_only: bool,
        st: &St,
    ) -> Result<(), L1Error> {
        let eligible = sz != 0 || reduce_only;
        if !eligible {
            return Err(L1Error::ZeroSize);
        }
        if self.halted.contains(&asset) {
            return Err(L1Error::Halted);
        }
        if let Some(hip3) = &self.hip3 {
            let mode = st.mode;
            match unsafe { check_cross(self, *user, asset, reduce_only, mode) } {
                Status::Passed => {}
                e => return Err(L1Error::Cross(wire(asset), e)),
            }
            if self.users.len() >= hip3.max_users && !self.users.contains(user) {
                return Err(L1Error::NotWhitelisted);
            }
        }
        Ok(())
    }
}
