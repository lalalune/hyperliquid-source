//! Node #115. CreateSubAccount, SubAccountModify and SubAccountTransfer.
//! The tracker indexes children by the original caller. Only the common
//! admission checks use the alias-resolved identity.

use crate::{
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    schedule_cancel::Volumes,
    selection::{load, ActionView, Admission, DispatchError, HandlerContext, HandlerResult},
    set_referrer::Moment,
};
use action_wire::Address;
use std::{collections::BTreeMap, num::NonZeroU32};
use vaults::sub_account::{
    max_sub_accounts_for_volume, modify_sub_account, validate_sub_account_label,
    ExistingSubAccount, SubAccountReject, MIN_VOLUME_RAW, TAG_ERR_LIMIT_REACHED,
    VOLUME_DISPLAY_DIVISOR,
};

/// The fields compared by 0x285cc57. None ignores the eight unused doubles.
/// Using f64 comparisons preserves unordered and signed-zero behavior.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct AccountSettings {
    pub rates: [f64; 5],
    pub extra: Option<(NonZeroU32, [f64; 8])>,
    pub factor: f64,
}

#[derive(Default, Debug)]
pub struct SubAccounts {
    /// +0x3c58, retaining insertion order within each vector.
    pub children: BTreeMap<Address, Vec<ExistingSubAccount>>,
    /// Additions to the borrowed +0x3ca0 index in Admission::aliases.
    added_owners: BTreeMap<Address, Address>,
    /// The last twelve bytes of each appended 64-byte record.
    pub created: BTreeMap<Address, Moment>,
    /// +0x7d8 +0x68 and the active rows of the +0x888 override table.
    pub default_rates: [f64; 4],
    pub settings: BTreeMap<Address, AccountSettings>,
}

/// 0x44e8140. The string is dynamic, so its first word points past four
/// head words. Neither the label nor a request nonce is in the preimage.
pub fn address_preimage(owner: Address, count: u64, now: Moment) -> [u8; 192] {
    let (days, seconds, nanos) = now.parts();
    let millis = (i64::from(days) - 719_163) * 86_400_000
        + i64::from(seconds) * 1000
        + i64::from(nanos / 1_000_000);
    let mut abi = [0u8; 192];
    abi[31] = 128;
    abi[44..64].copy_from_slice(&owner);
    abi[88..96].copy_from_slice(&count.to_be_bytes());
    abi[120..128].copy_from_slice(&millis.max(0).to_be_bytes());
    abi[159] = 16;
    abi[160..176].copy_from_slice(b"createSubAccount");
    abi
}

/// 0x366aee9 selects digest bytes 0..20.
pub fn derive_address(owner: Address, count: u64, now: Moment) -> Address {
    action_wire::keccak256(&address_preimage(owner, count, now))[..20]
        .try_into()
        .unwrap()
}

fn address(action: &ActionView<'_>, at: usize) -> Result<Address, DispatchError> {
    Ok(action
        .bytes
        .get(at..at + 20)
        .ok_or(DispatchError::Truncated)?
        .try_into()
        .unwrap())
}

impl SubAccounts {
    /// Put back a child that an earlier create action made: its row after those
    /// of the same owner, its time and its entry in the index.
    pub fn restore(&mut self, owner: Address, row: ExistingSubAccount, created: Moment) {
        self.added_owners.insert(row.address, owner);
        self.created.insert(row.address, created);
        self.children.entry(owner).or_default().push(row);
    }

    /// Both 0x285c965 and 0x2c75f4f use only the first aggregate lane.
    pub fn scaled_volume(&self, owner: Address, volumes: &Volumes) -> u64 {
        let volume = |key| volumes.aggregate(key).scaled;
        self.children
            .get(&owner)
            .into_iter()
            .flatten()
            .fold(volume(owner), |v, row| {
                v.saturating_add(volume(row.address))
            })
    }

    pub(crate) fn effective_settings(&self, user: &Address) -> AccountSettings {
        if *user == [0xff; 20] || *user == [0xfe; 20] {
            return AccountSettings::default();
        }
        self.settings.get(user).copied().unwrap_or_else(|| {
            let [a, b, c, d] = self.default_rates;
            AccountSettings {
                rates: [a, b, c, d, 0.0],
                extra: None,
                factor: 1.0,
            }
        })
    }

    pub(crate) fn modify<R>(
        &mut self,
        action: &ActionView<'_>,
        caller: Address,
    ) -> Result<HandlerResult<R>, DispatchError> {
        let account = address(action, 0x20)?;
        let missing = DispatchError::SubAccountNotRegistered { caller, account };
        let rows = self
            .children
            .get_mut(&caller)
            .map(Vec::as_mut_slice)
            .unwrap_or_default();
        if load(action.bytes, 8, 8)? == 1 << 63 {
            // A missing label still runs the ownership scan, bypassing
            // both length guards and the detached string.
            if !rows.iter().any(|row| row.address == account) {
                return Err(missing);
            }
        } else {
            modify_sub_account(rows, account, action.text(8)?).map_err(|error| match error {
                SubAccountReject::SubAccountNotFound => missing,
                other => DispatchError::Rejected(other.tag()),
            })?;
        }
        Ok(HandlerResult::Success)
    }
}

impl Admission<'_> {
    pub(crate) fn registered_owner(
        &self,
        account: &Address,
    ) -> Result<Option<Address>, DispatchError> {
        if let Some(&owner) = self.accounts.sub_accounts.added_owners.get(account) {
            return Ok(Some(owner));
        }
        self.aliases
            .registered_owner(account)
            .map_err(DispatchError::Alias)
    }

    pub(crate) fn create_sub_account<R>(
        &mut self,
        action: &ActionView<'_>,
        owner: Address,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        let now = ctx.now.ok_or(DispatchError::MissingTime)?;
        let rows = self
            .accounts
            .sub_accounts
            .children
            .get(&owner)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let count = rows.len() as u64;
        let account = derive_address(owner, count, now);
        let collision = DispatchError::DuplicateSubAccount(account);
        if self.state.users.contains_key(&account) {
            return Err(collision);
        }

        let total = self.accounts.sub_accounts.scaled_volume(owner, &ctx.cancel_volumes);
        if total < MIN_VOLUME_RAW {
            return Err(DispatchError::SubAccountVolume {
                reported_bits: (total as f64 / VOLUME_DISPLAY_DIVISOR).to_bits(),
            });
        }
        if count >= max_sub_accounts_for_volume(total) {
            return Err(DispatchError::Rejected(TAG_ERR_LIMIT_REACHED));
        }
        if self.registered_owner(&account)?.is_some() {
            return Err(collision);
        }
        let label = action.text(8)?;
        let labels: Vec<_> = rows.iter().map(|entry| entry.label.as_str()).collect();
        validate_sub_account_label(label, &labels).map_err(|e| DispatchError::Rejected(e.tag()))?;

        let tracker = &mut self.accounts.sub_accounts;
        tracker.added_owners.insert(account, owner);
        tracker
            .children
            .entry(owner)
            .or_default()
            .push(ExistingSubAccount {
                address: account,
                label: label.to_owned(),
            });
        tracker.created.insert(account, now);
        let inherited = tracker.effective_settings(&owner);
        if inherited != tracker.effective_settings(&account) {
            tracker.settings.insert(account, inherited);
        }
        self.state.users.insert(account, None);
        self.accounts
            .rewards
            .spot
            .user_states
            .entry(account)
            .or_default();
        Ok(HandlerResult::SubAccountCreated(account))
    }

    pub(crate) fn sub_account_transfer<R>(
        &mut self,
        action: &ActionView<'_>,
        original: Address,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use DispatchError::{
            InvalidSubAccountTransfer, MissingDexRoot, Overflow, Quantity, Rejected,
        };
        ctx.check_transfer_class(&original)?;
        let account = address(action, 0x10)?;
        ctx.check_transfer_class(&account)?;
        let amount = load(action.bytes, 8, 8)?;
        if amount >= LIMIT {
            return Err(Overflow(amount));
        }
        if amount == 0 {
            return Err(Rejected(0x32));
        }
        let (from, to) = if load(action.bytes, 0x24, 1)? == 0 {
            (account, original)
        } else {
            (original, account)
        };
        if self.registered_owner(&account)? != Some(original) {
            return Err(InvalidSubAccountTransfer { from, to });
        }
        if self.state.dexes.is_empty() {
            return Err(MissingDexRoot);
        }
        let ledger = self.accounts.weight_ledger.as_mut().ok_or(MissingDexRoot)?;
        let available = node115_quantity_source::quantity(ledger, from).map_err(Quantity)?;
        if available < amount {
            return Err(Rejected(0x34));
        }

        // 0x447db40 then 0x4472ea0. In particular, aliased endpoints
        // share the same row. The temporary at 0x3fbb2a0 is dropped.
        let amount = amount as i64;
        let debit = ledger.accounts.entry(from).or_default();
        debit.base = debit.base.saturating_sub(amount);
        let credit = ledger.accounts.entry(to).or_default();
        credit.base = credit.base.saturating_add(amount);
        for (user, value) in [(from, -amount), (to, amount)] {
            self.state.users.entry(user).or_insert(None);
            // Both 0x2a8a8e0 calls pass None in ECX.
            for map in [&mut self.state.user_value, &mut self.state.secondary_value] {
                let slot = map.entry(user).or_default();
                *slot = slot.saturating_add(value / 10_000);
            }
        }
        Ok(HandlerResult::Success)
    }
}
