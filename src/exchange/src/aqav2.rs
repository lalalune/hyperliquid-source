//! Inner authorizeAqav2Role handler at 0x2962880, node #115.
//! The caller supplies the identity after the action wrapper's admission checks.

use crate::{
    orchestrator::Exchange,
    stake_requirement::{StakeCheckOutcome, StakeInputs, StakeRequirement},
    Address,
};
use action_wire::user::Aqav2Role;
use node115_assets::{MetaError, Token};
use node115_base::l1_map::L1Map;

/// The compact representation of owner +0x3968 has 40-byte rows.
/// The token and role occupy +0x18 and +0x20 following the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aqav2Authorization {
    pub token: Token,
    pub role: Aqav2Role,
}

pub type Aqav2Roles = L1Map<Address, Aqav2Authorization>;

pub const UNKNOWN_TOKEN: u16 = 0xfa;
pub const NONZERO_TOKEN: u16 = 0x101;
pub const ALREADY_AUTHORIZED: u16 = 0x102;

/// Only the outer action tag and the live inner error tag are projected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aqav2Outcome {
    Authorized,
    Rejected(u16),
}

impl Aqav2Outcome {
    pub const fn action_tag(self) -> u8 {
        match self {
            Self::Authorized => 0x0e,
            Self::Rejected(_) => 0x0f,
        }
    }
}

impl Exchange {
    /// Both the token bound at 0x296289a and spot stake selection use the
    /// same +0xb8 length. The new role counts as one extra unit until insertion.
    pub fn authorize_aqav2_role(
        &mut self,
        user: Address,
        token: Token,
        role: Aqav2Role,
        inputs: &StakeInputs<'_>,
    ) -> Result<Aqav2Outcome, MetaError> {
        if token.0 >= inputs.tokens.len() as u64 {
            return Ok(Aqav2Outcome::Rejected(UNKNOWN_TOKEN));
        }
        if token.0 != 0 {
            return Ok(Aqav2Outcome::Rejected(NONZERO_TOKEN));
        }
        if self.aqav2_roles.get(&user).is_some() {
            return Ok(Aqav2Outcome::Rejected(ALREADY_AUTHORIZED));
        }
        let extra = Some(StakeRequirement::UserSetMembership);
        match self.check_stake_requirement(user, extra, inputs)? {
            StakeCheckOutcome::Rejected { tag, .. } => Ok(Aqav2Outcome::Rejected(tag)),
            StakeCheckOutcome::Ok { .. } => {
                self.aqav2_roles
                    .insert(user, Aqav2Authorization { token, role });
                Ok(Aqav2Outcome::Authorized)
            }
        }
    }
}
