//! Fresh userVaultEquities for a standalone vault with no positions.
//! See RE-012-i11361-user-vault-equities for the two balance sources and lock.

use super::Vaults;
use crate::perp_ledger::PerpLedger;
use crate::spot_state::decimal;
use action_wire::Address;
use chrono::{Datelike, NaiveDate};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use info_api::response::extended::UserVaultEquityEntry;
use vaults::amount::vault_amount;
use vaults::deposit::DepositorRecord;
use vaults::withdraw::WithdrawDepositor;

impl Vaults {
    pub(crate) fn equities(
        &self,
        user: &Address,
        perps: &PerpLedger,
        spot: &SpotClearinghouse,
    ) -> Result<Vec<UserVaultEquityEntry>, &'static str> {
        let mut rows = Vec::new();
        if !self.rows.is_empty() && perps.markets.is_empty() {
            return Err("missing Main clearinghouse");
        }
        for (key, vault) in &self.rows {
            // The native projection at 0x44ab020 checks the follower before
            // computing equity. It has no closed-vault filter.
            let Some(entry) = vault.entries.get(user) else {
                continue;
            };
            if vault.mode == 2 || !vault.children.is_empty() || vault.borrow_lend_enabled {
                return Err("unsupported vault relationship or lending state");
            }
            let trading = perps.trading.as_ref().ok_or("missing trading data")?;
            let account = &vault.address;
            if trading
                .positions_of(account)
                .any(|(_, p)| p.size != 0 || p.isolated_balance != 0)
            {
                return Err("a vault position requires valuation");
            }
            let cash = perps
                .balances
                .get(account)
                .copied()
                .ok_or("missing vault cash balance")?;
            // 0x44a9430 adds token zero's total divided by 100 to the Main
            // account base. This engine has no borrow/lend supply rows.
            let total = spot.user_balance(account, 0).total;
            let value = vault_amount(Some(cash), 0, total, false, 0, 0).value;
            // The caller drops nonpositive projections before reading the lock.
            let units = vaults::finite_clamp_i64(entry.weight * value as f64);
            if units <= 0 {
                continue;
            }
            let locked_until_timestamp =
                lock_expiry(entry, vault.lockup_seconds).ok_or("invalid vault deposit time")?;
            rows.push(UserVaultEquityEntry {
                vault_address: *key,
                equity: decimal(units as f64 / 1e6),
                locked_until_timestamp,
            });
        }
        Ok(rows)
    }
}

// 0x44acdc0 adds the lock to the follower's packed timestamp at +0x24.
// Local deposits use ordinary seconds and a whole-second lockup.
fn lock_expiry(entry: &DepositorRecord, seconds: u32) -> Option<u64> {
    let word = |at| u32::from_le_bytes(entry.timestamp_aux[at..at + 4].try_into().unwrap());
    let raw = word(0);
    let date = NaiveDate::from_yo_opt((raw as i32) >> 13, (raw >> 4) & 511)?;
    if l1_shared::daycount_date::node115_date_from_ce_days(date.num_days_from_ce()) != raw
        || word(4) >= 86_400
        || word(8) >= 1_000_000_000
    {
        return None;
    }
    let at = WithdrawDepositor::from_deposit(entry, f64::from(seconds)).unlock_time;
    let days = i64::from(at.date_days) - 719_163;
    let millis = (days * 86_400 + i64::from(at.seconds)) * 1_000 + i64::from(at.nanos / 1_000_000);
    Some(millis.max(0) as u64)
}
