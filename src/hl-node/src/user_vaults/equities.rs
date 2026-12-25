//! Fresh `userVaultEquities` and `vaultSummaries` for standalone vaults with no positions.
//! See RE-012-i11361-user-vault-equities and RE-012-node115-vault-summaries-{response,cache-read}.

use super::Vaults;
use crate::perp_ledger::PerpLedger;
use crate::spot_state::decimal;
use action_wire::Address;
use chrono::{Datelike, NaiveDate};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::action_dispatch::set_referrer::Moment;
use exchange::action_dispatch::vault::Vault;
use info_api::response::extended::{LeadingVaultEntry, UserVaultEquityEntry};
use info_api::response::vault_summaries::{VaultRelationship, VaultSummary, VaultSummarySource};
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
            let value = standalone_vault_equity(vault, perps, spot)?;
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

    /// `leadingVaults` and `totalVaultEquity` of `webData2` and of the first row of
    /// `webData3` (`0x2b80e80`, RE-015-i3921-web-data-state-115).
    pub(crate) fn web_data(
        &self,
        user: &Address,
        perps: &PerpLedger,
        spot: &SpotClearinghouse,
    ) -> Result<(Vec<LeadingVaultEntry>, f64), &'static str> {
        let leading = self.rows.iter().filter(|(_, vault)| vault.leader == *user && !vault.closed);
        let leading = leading.map(|(key, vault)| LeadingVaultEntry { address: *key, name: vault.name.clone() });
        if !self.rows.is_empty() && perps.markets.is_empty() {
            return Err("missing Main clearinghouse");
        }
        let mut total = 0_u64;
        for vault in self.rows.values() {
            let Some(entry) = vault.entries.get(user) else {
                continue;
            };
            let value = standalone_vault_equity(vault, perps, spot)?;
            let units = vaults::finite_clamp_i64(entry.weight * value as f64).max(0) as u64;
            total = total.saturating_add(if units > u64::MAX / 100 {
                // `0x2b81281` skips the price.
                units
            } else {
                let price = perps.trading.as_ref().ok_or("missing trading data")?.terms.quote_price;
                vaults::finite_clamp_i64(units as f64 * price).clamp(0, i64::MAX / 100) as u64
            });
        }
        Ok((leading.collect(), total as f64 / 1e6))
    }

    /// The vault table length that the `num_vaults` stage reads (`[Exchange + 0x15a0]`).
    pub(crate) fn len(&self) -> usize {
        self.rows.len()
    }

    /// Build fresh #115 `vaultSummaries` records in ascending vault key order
    /// (`0x2382fa0` -> `0x2ed78c0`). An empty vault table requires no Main
    /// clearinghouse; any unpriceable or incomplete vault fails the whole query.
    pub(crate) fn summaries(
        &self,
        perps: &PerpLedger,
        spot: &SpotClearinghouse,
    ) -> Result<Vec<VaultSummary>, &'static str> {
        let mut rows = Vec::with_capacity(self.rows.len());
        if self.rows.is_empty() {
            return Ok(rows);
        }
        if perps.markets.is_empty() {
            return Err("missing Main clearinghouse");
        }
        for vault in self.rows.values() {
            let relationship = match (vault.mode, vault.children.is_empty()) {
                (0, true) => VaultRelationship::Normal,
                (1, true) => VaultRelationship::Child,
                _ => return Err("unsupported vault relationship or lending state"),
            };
            let equity = standalone_vault_equity(vault, perps, spot)?;
            let created = vault.created.ok_or("missing vault creation time")?;
            let source = VaultSummarySource {
                name: &vault.name,
                vault_address: vault.address,
                leader: vault.leader,
                is_closed: vault.closed,
                relationship: &relationship,
                create_time_millis: moment_unix_millis(created),
            };
            rows.push(VaultSummary::from_source(&source, equity));
        }
        Ok(rows)
    }
}

/// Exact #115 `0x44a9430` / `0x44aad40` equity for a standalone vault without
/// open positions, isolated margin, parent child aggregation, or lending rows.
fn standalone_vault_equity(
    vault: &Vault,
    perps: &PerpLedger,
    spot: &SpotClearinghouse,
) -> Result<i64, &'static str> {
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
    Ok(vault_amount(Some(cash), 0, total, false, 0, 0).value)
}

/// Whole Unix milliseconds floored at zero, matching #115 `0x2ed79a0..0x2ed7a47`
/// (`node115-base` `time::unix_millis`).
fn moment_unix_millis(moment: Moment) -> u64 {
    let (days, seconds, nanos) = moment.parts();
    let unix_days = i64::from(days) - 719_163;
    let total_secs = unix_days * 86_400 + i64::from(seconds);
    (total_secs * 1_000 + i64::from(nanos / 1_000_000)).max(0) as u64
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
