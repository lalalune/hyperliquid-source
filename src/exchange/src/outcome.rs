//! Outcome conversion in the user and book paths. See the RE-010 exchange
//! outcome and outcome-carriers packets for caller and layout evidence.

use crate::Address;
use std::collections::BTreeSet;

/// Common rejection for a failed outcome operation.
pub const REJECTED: u16 = 0x155;
pub const SUCCESS: u16 = 0x1a2;

/// State shared by the outcome conversions within a single exchange.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OutcomeState {
    /// Owner +0x2a8. This path only ever sets it.
    pub flagged: bool,
    /// Owner +0xb78 or +0x16e8, depending on the layout.
    pub affected: BTreeSet<Address>,
}

impl OutcomeState {
    /// At 0x2c269b0, 0x555d0a0 and 0x555d150 the previous operation
    /// supplies a byte, or the caller supplies 0x25 directly.
    pub fn record_status(
        &mut self,
        status: u8,
        address: Option<Address>,
        diagnostic: impl FnOnce(&Self, u32),
    ) -> u16 {
        if status == 0x25 {
            return SUCCESS;
        }
        self.record_failure(address, diagnostic)
    }

    /// First conversion in 0x22e8390, at 0x2c267b0. The caller inspects
    /// the first eight bytes again after this narrower test.
    pub fn record_preparation(
        &mut self,
        record: [u8; 80],
        address: Option<Address>,
        diagnostic: impl FnOnce(&Self, u32),
    ) -> Result<[u8; 80], u16> {
        if record[..4] == 3_u32.to_le_bytes() {
            return Err(self.record_failure(address, diagnostic));
        }
        Ok(record)
    }

    /// Second conversion at 0x2c26590. Ok preserves the inner record,
    /// including ordinary errors. Only the reserved tag triggers rejection.
    pub fn record_operation(
        &mut self,
        record: [u8; 112],
        address: Option<Address>,
        diagnostic: impl FnOnce(&Self, u32),
    ) -> Result<[u8; 112], u16> {
        if record[..2] == 0x1a3_u16.to_le_bytes() {
            return Err(self.record_failure(address, diagnostic));
        }
        Ok(record)
    }

    // The diagnostic observes the flag and the original set of addresses.
    pub(crate) fn record_failure(
        &mut self,
        address: Option<Address>,
        diagnostic: impl FnOnce(&Self, u32),
    ) -> u16 {
        self.flagged = true;
        diagnostic(self, 4);
        if let Some(user) = address {
            if user != [0; 20] {
                self.affected.insert(user);
            }
        }
        REJECTED
    }
}

/// Value addressed by the outcome deployer lookup at 0x420e470.
/// Only the byte at +0x4c is interpreted. The other fields are opaque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct OutcomeDeployerRecord(pub [u8; 0x50]);

/// Map at +0x140 in the object passed to 0x420e470.
pub type OutcomeDeployers = node115_base::l1_map::L1Map<Address, OutcomeDeployerRecord>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployerError {
    Missing,
    Inactive,
}

impl DeployerError {
    /// Both errors return tag 0x191 with a different static string.
    pub const TAG: u16 = 0x191;

    pub const fn message(self) -> &'static str {
        match self {
            Self::Missing => "not an outcome deployer",
            Self::Inactive => "not an active outcome deployer",
        }
    }
}

/// On success the native return stores 0x1a2 followed by the 20 input bytes.
pub fn check_outcome_deployer(
    user: &Address,
    deployers: &OutcomeDeployers,
) -> Result<Address, DeployerError> {
    let entry = deployers.get(user).ok_or(DeployerError::Missing)?;
    if entry.0[0x4c] == 0 {
        return Err(DeployerError::Inactive);
    }
    Ok(*user)
}
