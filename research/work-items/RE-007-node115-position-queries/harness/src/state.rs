//! Questions about one user's position in one asset.
use crate::account::Account;
use crate::meta::{Leverage, Meta};
use crate::users::{User, Users, NO_ACCOUNT};

#[repr(C)]
pub struct State {
    pub meta: Meta,
    pub users: Users,
    pub words: [u64; 90],
    pub limits: Option<String>,
}

/// Only variants 21, 22 and 27 are returned here. `Text` holds the niche.
#[rustfmt::skip]
pub enum Status {
    V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16,
    V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, Passed,
    Text(String),
}

/// The last argument of 0x4488820. Its meaning is unknown.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Mode {
    M0,
    M1,
    M2,
}

impl State {
    #[inline(always)]
    fn account(&self, user: &User) -> &Account {
        self.users.get(user).unwrap_or(&NO_ACCOUNT)
    }

    /// The signed size, zero without a position.
    #[inline(never)]
    pub fn size(&self, user: &User, asset: u64) -> i64 {
        self.account(user).position(asset).map_or(0, |p| p.size)
    }

    #[inline(never)]
    pub fn word_30(&self, asset: u64, user: &User) -> Option<u64> {
        self.account(user).position(asset).map(|p| p.word_30)
    }

    /// Whether the position is exactly this quantity on this side.
    #[inline(never)]
    pub fn is_exactly(&self, user: &User, asset: u64, quantity: u64, side: bool) -> bool {
        let size = self.account(user).position(asset).map_or(0, |p| p.size);
        let quantity = i64::try_from(quantity).unwrap();
        size == if side { quantity } else { -quantity }
    }

    /// Passes if the position, or else the asset, is isolated.
    #[inline(never)]
    pub fn check_cross(&self, user: &User, asset: u64, flag: bool, mode: Mode) -> Status {
        if self.limits.is_none() {
            return Status::Passed;
        }
        let isolated = self.account(user).position(asset).map_or_else(
            || self.meta.get(asset).unwrap().only_isolated,
            |p| matches!(p.leverage, Leverage::Isolated(..)),
        );
        if isolated {
            return Status::Passed;
        }
        match mode {
            Mode::M0 => Status::V22,
            Mode::M1 => {
                if flag {
                    Status::Passed
                } else {
                    Status::V21
                }
            }
            Mode::M2 => Status::Passed,
        }
    }
}
