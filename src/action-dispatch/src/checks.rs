//! Checks shared by the #115 handler entries. The maps project only fields read
//! by these functions. They aren't a decoder for arbitrary exchange memory.

use crate::admission::PRIOR_KEY_REJECT_CODE;
use action_wire::Address;
use std::collections::{BTreeMap, BTreeSet};

pub const FROZEN_TOKEN: u16 = 0x16e;
pub const APPROVAL_REQUIRED: u16 = 0x19d;
pub const INCOMPATIBLE_ASSETS: u16 = 0x19f;
pub const INCOMPATIBLE_USER: u16 = 0x1a0;
pub const MISSING_USER: u16 = 0x36;

/// The inner discriminants are 0 and 1. The payload is an internal index,
/// after converting the external asset number.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}

/// Declaration order matters for error precedence. The insertion comparator
/// at 0x243d590 orders the 16-byte keys by (outer kind, inner kind, payload).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AdmissionKey {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    /// Tag 6. The second check uses the inverse of the payload bit.
    Explicit(bool),
}

pub type Selection = BTreeSet<AdmissionKey>;

#[derive(Default, Debug)]
pub struct SpotState {
    /// First two words of each 32-byte record at exchange +0x98.
    pub pairs: Vec<[usize; 2]>,
    /// A token row with +0x10 != 1 has no active freeze set.
    pub frozen: Vec<Option<BTreeSet<Address>>>,
    /// Keys of the set and map tested at +0x290 and +0xd8 respectively.
    /// The latter's two nonzero results have identical effects in check 2.
    pub classified: BTreeSet<usize>,
}

impl SpotState {
    fn frozen_for(&self, token: usize, user: &Address) -> bool {
        self.frozen[token]
            .as_ref()
            .is_some_and(|set| set.contains(user))
    }

    /// 0x3c48920. The second token is not inspected on a first-token hit.
    fn pair_frozen(&self, user: &Address, index: usize) -> bool {
        let [first, second] = self.pairs[index];
        self.frozen_for(first, user) || self.frozen_for(second, user)
    }

    /// 0x2c202b0. An invalid internal index is a state invariant failure.
    /// This check runs to completion before any approval or user class check.
    pub fn check_frozen(&self, user: &Address, keys: &Selection) -> Result<(), u16> {
        for key in keys {
            let frozen = match *key {
                AdmissionKey::Market(Market::Spot(index)) => self.pair_frozen(user, index),
                AdmissionKey::Token(index) => self.frozen_for(index, user),
                _ => false,
            };
            if frozen {
                return Err(FROZEN_TOKEN);
            }
        }
        Ok(())
    }
}

#[derive(Default, Debug)]
pub struct DexState {
    /// +0x10 of a 0x510-byte row.
    pub market_count: usize,
    /// Active row name from +0x4a0. A missing name models +0x378 == i64::MIN.
    pub name: Option<Vec<u8>>,
    /// None covers both unrestricted branches at 0x45276bc and 0x45276d9.
    /// Present entries store the reduce-only bit. Missing and native value
    /// 2 both mean approval required.
    pub approvals: Option<BTreeMap<Address, bool>>,
}

impl DexState {
    /// 0x4527670, reached through slot 0x64e7a90.
    fn class(&self, user: &Address, reducing: bool) -> Result<bool, u16> {
        match &self.approvals {
            None => Ok(true),
            Some(rows) => match rows.get(user) {
                None => Err(APPROVAL_REQUIRED),
                Some(true) if !reducing => Err(PRIOR_KEY_REJECT_CODE),
                Some(_) => Ok(false),
            },
        }
    }
}

#[derive(Default, Debug)]
pub struct TradingState {
    pub spot: SpotState,
    pub dexes: Vec<DexState>,
    /// User map +0x968, value byte +0x3d. None represents byte 2.
    pub users: BTreeMap<Address, Option<bool>>,
    /// Signed counter at +0x10 of the same user value, updated by 0x2a8a8e0.
    pub user_value: BTreeMap<Address, i64>,
    /// +0x18 in that row. An absent secondary amount uses the primary delta.
    pub secondary_value: BTreeMap<Address, i64>,
    /// EvmUserModify writes the original user's entry at +0x1c.
    pub evm_users: BTreeMap<Address, u8>,
}

impl TradingState {
    /// 0x2c206b0. Merge the contributions before touching the user record.
    /// An unclassified token contributes nothing, not a false class.
    pub fn check_class(
        &mut self,
        user: Address,
        keys: Selection,
        reducing: bool,
    ) -> Result<(), u16> {
        let mut class = None;
        for key in keys {
            let next = match key {
                AdmissionKey::Dex(index) => self.dexes[index].class(&user, reducing)?,
                AdmissionKey::Market(Market::Perp(index)) => {
                    self.dexes[index / 10_000].class(&user, reducing)?
                }
                AdmissionKey::Market(Market::Spot(index)) => {
                    if !self.spot.classified.contains(&self.spot.pairs[index][0]) {
                        continue;
                    }
                    true
                }
                AdmissionKey::Token(index) => {
                    if !self.spot.classified.contains(&index) {
                        continue;
                    }
                    true
                }
                AdmissionKey::Outcome => true,
                AdmissionKey::Explicit(value) => !value,
            };
            if class.is_some_and(|previous| previous != next) {
                return Err(INCOMPATIBLE_ASSETS);
            }
            class = Some(next);
        }

        if let Some(next) = class {
            if user != [0; 20] && !is_special_address(&user) {
                let stored = self.users.get_mut(&user).ok_or(MISSING_USER)?;
                match stored {
                    None => *stored = Some(next),
                    Some(old) if *old != next => return Err(INCOMPATIBLE_USER),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    pub fn check(&mut self, user: Address, keys: Selection, reducing: bool) -> Result<(), u16> {
        self.spot.check_frozen(&user, &keys)?;
        self.check_class(user, keys, reducing)
    }
}

mod keys;
mod special;
pub use special::is_special_address;

#[cfg(test)]
mod address_tests;
