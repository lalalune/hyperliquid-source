//! Retry a maker capacity result after account preparation, node #115.
//! RE-010-node115-exchange-perp-retry at 0x23ecf54..0x23ed0b4.
use crate::perp_ledgers::{publish_user, TransferBalances};
use crate::{
    orchestrator::Exchange, perp_fill_margin::PerpMatch, perp_match_size::MakerStatus,
    placement_accounts::PlacementState, trading::OrderError, Address,
};
use action_dispatch::{
    account_preparation::Book,
    accounts::AccountState,
    selection::{Admission, HandlerContext},
};
use node115_assets::PerpAsset;

pub trait MatchAccounts: PlacementState {
    fn publish(
        &mut self,
        _ex: &Exchange,
        _asset: PerpAsset,
        _user: Address,
    ) -> Result<(), OrderError> {
        Ok(())
    }

    fn prepare_maker(
        &mut self,
        ex: &mut Exchange,
        asset: PerpAsset,
        user: Address,
    ) -> Result<bool, OrderError>;
}

/// The standalone match entry assumes makers without an account wrapper.
impl MatchAccounts for AccountState {
    fn prepare_maker(
        &mut self,
        _: &mut Exchange,
        _: PerpAsset,
        _: Address,
    ) -> Result<bool, OrderError> {
        Ok(false)
    }
}

/// The batch shares its admitted accounts and transfer ledger with every
/// maker. The maker path omits the taker's windows and restoration.
pub struct PerpMakerAccounts<'a, 'b, B> {
    pub admission: &'a mut Admission<'b>,
    pub handler: &'a HandlerContext,
    pub book: &'a mut B,
}

impl<B> PlacementState for PerpMakerAccounts<'_, '_, B> {
    fn accounts(&mut self) -> &mut AccountState {
        self.admission.accounts
    }
}

impl<B: Book> MatchAccounts for PerpMakerAccounts<'_, '_, B> {
    fn prepare_maker(
        &mut self,
        ex: &mut Exchange,
        asset: PerpAsset,
        user: Address,
    ) -> Result<bool, OrderError> {
        let class_four = match self.handler.transfer_classes.get(&user) {
            Some(4) if !self.handler.flag_7b8 => true,
            Some(3) if !self.handler.flag_7b9 => false,
            _ => return Ok(false),
        };
        let before = TransferBalances::read(self.book, self.admission.accounts, user);
        let result =
            self.admission
                .prepare_perp_maker(user, self.book, asset.pdi().0 as usize, class_four);
        before.apply(ex, self.book, self.admission.accounts, user)?;
        result.map_err(OrderError::AccountState)?;
        Ok(true)
    }

    fn publish(
        &mut self,
        ex: &Exchange,
        asset: PerpAsset,
        user: Address,
    ) -> Result<(), OrderError> {
        publish_user(ex, self.book, self.admission.accounts, asset, user)
    }
}

impl Exchange {
    /// Run the read-only 0x23f5460 decision once, or twice on an eligible
    /// capacity result. The caller settles only the returned decision.
    pub fn decide_perp_match(
        &mut self,
        asset: PerpAsset,
        user: Address,
        accounts: &mut impl MatchAccounts,
        mut attempt: impl FnMut(&Self, &AccountState) -> Result<PerpMatch, OrderError>,
    ) -> Result<PerpMatch, OrderError> {
        let first = attempt(self, accounts.accounts())?;
        if first.maker == MakerStatus::Capacity && accounts.prepare_maker(self, asset, user)? {
            attempt(self, accounts.accounts())
        } else {
            Ok(first)
        }
    }
}
