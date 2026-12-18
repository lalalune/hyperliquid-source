//! Sub-account address derivation at 0x366aca0.
use crate::{err::L1Err, hash::keccak256, map::SubAccountsByMaster, AbiEncode, Address, User};
use chrono::NaiveDateTime;
use std::hint::black_box;

/// 64-byte record; the tail addresses are read off the append at `0x366aaf7`.
pub struct SubAccount {
    pub name: String,
    pub sub_account_user: User,
    pub master: User,
}

pub struct SubAccountTracker {
    master_to_sub_accounts: SubAccountsByMaster,
}

impl SubAccountTracker {
    /// `0x366aca0..0x366af57`: the first 20 bytes of Keccak-256 over the ABI
    /// encoding of `("createSubAccount", master, existing count, time ms)`.
    #[inline(never)]
    pub fn new_sub_account_user(&self, master: User, time: &NaiveDateTime) -> Result<User, L1Err> {
        let n = self
            .master_to_sub_accounts
            .get(&master)
            .map_or(0, |sub_accounts| sub_accounts.len());
        let preimage = (
            "createSubAccount".to_string(),
            Address::from(master.0),
            n as u64,
            time_ms(time),
        );
        let bytes = preimage.encode();
        let hash = keccak256(bytes);
        Ok(hash.first_20())
    }
}

/// Milliseconds since the epoch, clamped at zero.
fn time_ms(time: &NaiveDateTime) -> u64 {
    time.and_utc().timestamp_millis().max(0) as u64
}

pub fn anchor() {
    black_box(
        SubAccountTracker::new_sub_account_user
            as fn(&SubAccountTracker, User, &NaiveDateTime) -> Result<User, L1Err>,
    );
}
