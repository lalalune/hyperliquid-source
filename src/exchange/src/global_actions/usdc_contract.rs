//! RE-010 #3912. Vote BB(l) at 0x28ce538, 0x538dac1 and 0x53988e1.
//! The projection contains token zero balances and the contract columns of
//! the token rows. The rest of the user and token metadata is not copied.
use super::GlobalActionError;
use crate::Address;
use node115_assets::{
    OverflowKind, SpotBalanceRow, SpotCreditOverflowSink, SpotCreditOverflowSite,
};
use std::collections::{BTreeMap, BTreeSet};

const ZERO: Address = [0; 20];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsdcContractState {
    /// Token +0x12c. Missing keys encode an absent EVM contract.
    pub contracts: BTreeMap<u64, (Address, i8)>,
    /// Exchange +0x4268 in layout A, +0x4dd8 in the longer layout.
    pub initial_usdc_evm_system_balance: u64,
    /// Token zero of the user map at +0x3f0.
    pub balances: BTreeMap<Address, SpotBalanceRow>,
    /// Membership only, for entry().or_default() at +0x968.
    pub records: BTreeSet<Address>,
    /// Users credited with token zero at +0x610.
    pub holders: BTreeSet<Address>,
}

impl UsdcContractState {
    pub fn apply(
        &mut self,
        address: Address,
        token_count: usize,
        special_token: Option<u64>,
        sink: &mut impl SpotCreditOverflowSink,
    ) -> Result<(), GlobalActionError> {
        let mut system = [0; 20];
        system[0] = 0x20;
        if special_token == Some(0) {
            system = [0x22; 20];
        }
        let row = self.balances.get(&system).copied().unwrap_or_default();
        let initial = self.initial_usdc_evm_system_balance;
        let amount = if address == ZERO {
            // 0x3bf50b6 checks both carry and the sum with the current hold.
            if row
                .hold
                .checked_add(initial)
                .is_none_or(|sum| sum > row.total)
            {
                return Err(GlobalActionError::Static(
                    "unable to unset usdc evm contract",
                ));
            }
            initial
        } else {
            if token_count == 0 {
                return Err(GlobalActionError::MissingTokenZero);
            }
            if self
                .contracts
                .range(..token_count as u64)
                .any(|(_, &(a, _))| a == address)
            {
                return Err(GlobalActionError::Static(
                    "Address is already used as EVM contract",
                ));
            }
            if initial != 0 {
                return Err(GlobalActionError::Static(
                    "must unset usdc evm contract first",
                ));
            }
            self.contracts.insert(0, (address, -2));
            row.total
        };

        self.records.insert(system);
        let balance = self.balances.entry(system).or_default();
        balance.total -= amount;
        balance.hold = balance.hold.checked_sub(amount).unwrap_or_else(|| {
            sink.report(SpotCreditOverflowSite::HoldSub, OverflowKind::UnsignedSub);
            0
        });
        if address == ZERO {
            // 0x2c55665 leaves the address and extra decimals intact.
            self.initial_usdc_evm_system_balance = 0;
        } else {
            let new_total = i64::MAX as u64;
            balance.total = new_total;
            let zero = self.balances.entry(ZERO).or_default();
            zero.total = zero.total.checked_add(amount).unwrap_or_else(|| {
                sink.report(SpotCreditOverflowSite::WeiAdd, OverflowKind::UnsignedAdd);
                u64::MAX
            });
            self.holders.extend([ZERO, system]);
            self.initial_usdc_evm_system_balance = new_total;
        }
        Ok(())
    }
}
