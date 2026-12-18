//! Subaccount creation probe at 0x366a620.
use crate::{err::L1Err, hash::keccak256, map::SubAccountsByMaster, AbiEncode, Address, User};
use chrono::NaiveDateTime;
use std::hint::black_box;

/// 64-byte record; the tail addresses are read off the append at `0x366aaf7`.
#[derive(Clone)]
pub struct SubAccount {
    pub name: Label,
    pub sub_account_user: User,
    pub master: User,
}

pub struct SubAccountTracker {
    master_to_sub_accounts: SubAccountsByMaster,
    sub_account_to_master: Reverse,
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
                .any(|sub_account| sub_account.name.0.to_lowercase() == lower)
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
        SubAccountTracker::create_sub_account
            as fn(
                &mut SubAccountTracker,
                User,
                String,
                u64,
                &NaiveDateTime,
            ) -> Result<SubAccount, L1Err>,
    );
    black_box(
        SubAccountTracker::new_sub_account_user
            as fn(&SubAccountTracker, User, &NaiveDateTime) -> Result<User, L1Err>,
    );
}
static CONFIG: std::sync::LazyLock<[u64; 3]> = std::sync::LazyLock::new(|| black_box([0; 3]));

impl SubAccountTracker {
    #[inline(never)]
    pub fn create_sub_account(
        &mut self,
        user: User,
        name: String,
        volume: u64,
        time: &NaiveDateTime,
    ) -> Result<SubAccount, L1Err> {
        if volume < 10_000_000 {
            return Err(L1Err::NotEnoughVolume(volume as f64 / 100.0));
        }
        if let Some(v) = self.master_to_sub_accounts.get(&user) {
            if v.len() >= 10 + (volume / 10_000_000_000).min(70) as usize {
                return Err(L1Err::TooManySubAccounts);
            }
        }
        let sub_account_user = self.new_sub_account_user(user, time)?;
        std::sync::LazyLock::force(&CONFIG);
        if self.exists(sub_account_user) {
            return Err(L1Err::SubAccountExists(sub_account_user));
        }
        let row = self.make_row(user, sub_account_user, name)?;
        assert!(self.sub_account_to_master.insert(sub_account_user, user).is_none());
        rows(key(&mut self.master_to_sub_accounts, &user)).push(row.clone());
        Ok(row)
    }
}

#[inline(never)]
fn put(t: &mut indexmap::IndexMap<User, User>, k: User, v: User) -> (usize, Option<User>) {
    t.insert_full(k, v)
}
#[inline(never)]
fn key<'a>(
    t: &'a mut SubAccountsByMaster,
    k: &User,
) -> indexmap::map::Entry<'a, User, Vec<SubAccount>> {
    t.entry(*k)
}
#[inline(never)]
fn rows(e: indexmap::map::Entry<'_, User, Vec<SubAccount>>) -> &mut Vec<SubAccount> {
    e.or_default()
}
impl SubAccountTracker {
    #[inline(always)]
    fn make_row(
        &self,
        user: User,
        sub_account_user: User,
        name: String,
    ) -> Result<SubAccount, L1Err> {
        let name = hl_i3925_b1_base::check_len(name, 100, || L1Err::NameTooLong)?;
        self.validate_name(user, &name)?;
        let row = SubAccount {
            name: Label(name),
            sub_account_user,
            master: user,
        };
        Ok(row)
    }
}

pub struct Label(String);
impl Clone for Label {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl SubAccountTracker {
    #[inline(always)]
    fn exists(&self, key: User) -> bool {
        self.sub_account_to_master.0.contains_key(&key)
    }
}

struct Reverse(indexmap::IndexMap<User, User>);
impl Reverse {
    #[inline(always)]
    fn insert(&mut self, k: User, v: User) -> Option<User> {
        put(&mut self.0, k, v).1
    }
}
