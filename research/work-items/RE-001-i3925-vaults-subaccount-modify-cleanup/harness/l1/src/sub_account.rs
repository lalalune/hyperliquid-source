//! Sub-account label validation (`0x366b350`) and address
//! derivation (`0x366aca0`, lead `l1/src/sub_account.rs`).
use crate::{
    err::L1Err,
    hash::{abi_encode, keccak256},
    map::SubAccountsByMaster,
    User,
};
use chrono::NaiveDateTime;
use std::hint::black_box;

/// 64-byte record; the tail addresses are read off the append at `0x366aaf7`.
pub struct SubAccount {
    pub name: String,
    pub sub_account_user: User,
    pub master: User,
}

pub struct SubAccountModify {
    pub name: Option<String>,
    pub sub_account_user: User,
}

pub struct SubAccountTracker {
    master_to_sub_accounts: SubAccountsByMaster,
}

impl SubAccountTracker {
    /// `0x366b350..0x366b4f9`: 1..=16 bytes, then case-insensitive uniqueness
    /// among the labels already registered under `master`.
    #[inline(never)]
    fn validate_name(&self, master: User, name: &str) -> Result<(), L1Err> {
        if name.is_empty() || name.len() > 16 {
            return Err(L1Err::InvalidSubAccountName);
        }
        let lower = name.to_lowercase();
        if let Some(sub_accounts) = self.master_to_sub_accounts.get(&master) {
            if sub_accounts
                .iter()
                .any(|sub_account| sub_account.name.to_lowercase() == lower)
            {
                Err(L1Err::DuplicateSubAccountName)
            } else {
                Ok(())
            }
        } else {
            Ok(())
        }
    }

    /// `0x366aca0..0x366af57`: the first 20 bytes of Keccak-256 over the ABI
    /// encoding of `("createSubAccount", master, existing count, time ms)`.
    #[inline(never)]
    pub fn new_sub_account_user(&self, master: User, time: &NaiveDateTime) -> Result<User, L1Err> {
        let n = self
            .master_to_sub_accounts
            .get(&master)
            .map_or(0, |sub_accounts| sub_accounts.len());
        let preimage = ("createSubAccount".to_string(), master, n, time_ms(time));
        let bytes = abi_encode(preimage);
        let hash = keccak256(bytes);
        Ok(hash.first_20())
    }

    /// `0x366b0d0` (narrowed, not matched): both length gates go through the
    /// cross-crate generic `check_len`; variant 344 has no fields, so the words
    /// next to its tag are values LLVM folded from the `Ok` path (phi with undef).
    pub fn modify_sub_account(&mut self, master: &User, action: SubAccountModify) -> Result<(), L1Err> {
        if let Some(name) = action.name.as_deref() {
            let name = hl_i3925_b1_base::check_len(name, 100, || L1Err::NameTooLong)?;
            self.validate_name(*master, name)?;
        }
        let Some(sub_accounts) = self.master_to_sub_accounts.get_mut(master) else {
            return Err(L1Err::SubAccountNotFound { user: *master, sub_account_user: action.sub_account_user });
        };
        let Some(sub_account) = sub_accounts.iter_mut().find(|s| s.sub_account_user == action.sub_account_user) else {
            return Err(L1Err::SubAccountNotFound { user: *master, sub_account_user: action.sub_account_user });
        };
        if let Some(name) = action.name {
            sub_account.name = hl_i3925_b1_base::check_len(name, 100, || L1Err::NameTooLong)?;
        }
        Ok(())
    }

    /// Harness caller. The target has two direct callers (`0x366a620`,
    /// `0x366b0d0`); this one only keeps the private function reachable.
    #[inline(never)]
    pub fn drive(&self, master: User, name: &str) -> Result<(), L1Err> {
        self.validate_name(master, name)?;
        self.master_to_sub_accounts.get(&master);
        Ok(())
    }
}

/// Milliseconds since the epoch, clamped at zero.
fn time_ms(time: &NaiveDateTime) -> u64 {
    time.and_utc().timestamp_millis().max(0) as u64
}

pub fn anchor() {
    black_box(SubAccountTracker::modify_sub_account as fn(&mut SubAccountTracker, &User, SubAccountModify) -> Result<(), L1Err>);
    black_box(SubAccountTracker::drive as fn(&SubAccountTracker, User, &str) -> Result<(), L1Err>);
    black_box(
        SubAccountTracker::new_sub_account_user
            as fn(&SubAccountTracker, User, &NaiveDateTime) -> Result<User, L1Err>,
    );
}
