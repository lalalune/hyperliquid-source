//! Availability at both 0x64e5078 calls, assuming initialized defaults.
use crate::deposit::PROTECTED_VAULT_SET_B;
use crate::weight_update::BaseLedger;
pub use crate::weight_update::{CapacityOverflow as Diagnostic, CapacityStop as Stop};
use crate::Address;
use std::collections::BTreeMap;

pub struct Availability<'a> {
    pub cap: u8,
    /// Logical +0xa8 lookup, row word +0x48.
    pub reserves: &'a BTreeMap<Address, u64>,
}

impl Availability<'_> {
    /// A missing source reads the empty fallback without inserting a row.
    /// The requirement unwrap precedes the address exemption.
    pub fn read(
        &self,
        ledger: &BaseLedger,
        parameters: &[[u64; 12]],
        vault: Address,
        report: impl FnMut(Diagnostic),
    ) -> Result<i64, Stop> {
        ledger
            .capacity(
                vault,
                parameters,
                self.cap,
                |key| PROTECTED_VAULT_SET_B.contains(&key),
                |key| self.reserves.get(&key).copied(),
                report,
            )
            .map(|amount| amount as i64)
    }
}
