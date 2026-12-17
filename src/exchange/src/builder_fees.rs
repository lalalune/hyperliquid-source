//! Builder fee authorization at 0x2d41d66 and the corresponding timed
//! paths. See RE-010-node115-exchange-builder-fees for node #115.
use crate::{
    orchestrator::Exchange,
    trading::{OrderContext, OrderError, PerpOrder},
    Address,
};
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    order_batch::Batch,
};
use action_wire::user::orders::Builder;
use std::collections::BTreeSet;

/// Snapshot used by 0x2c6eb00 and the owner lookup. The perp sets are
/// the account indices from each clearinghouse, including users with no
/// current position. The last index (+0x3f0) is shared across DEXs.
pub struct OrderAccounts<'a> {
    pub aliases: &'a AliasTable<'a>,
    pub perp_users: &'a [BTreeSet<Address>],
    pub spot_users: &'a BTreeSet<Address>,
}

impl OrderAccounts<'_> {
    pub(crate) fn owner(&self, user: Address) -> Result<Address, OrderError> {
        // This branch reads +0x3ca0 without consulting the override at +0xa18.
        self.aliases
            .resolve(&Overrides::Tree(&Default::default()), user)
            .map_err(|_| OrderError::InvalidLayout)
    }

    fn validate_shares(&self, builder: &Builder) -> Result<(), OrderError> {
        if builder.shares.len() > 5 {
            return Err(OrderError::Status(0x13d));
        }
        let mut seen = BTreeSet::from([builder.builder]);
        let mut total = 0_u64;
        for row in &builder.shares {
            total = total
                .checked_add(row.share)
                .filter(|&n| row.share != 0 && n <= 100_000)
                .ok_or(OrderError::Status(0x13e))?;
            if !seen.insert(row.builder) {
                return Err(OrderError::Status(0x13f));
            }
            if !self
                .perp_users
                .iter()
                .any(|users| users.contains(&row.builder))
                && !self.spot_users.contains(&row.builder)
            {
                return Err(OrderError::Status(0x140));
            }
        }
        Ok(())
    }
}

impl Exchange {
    /// Resolve the owner and check the builder approval before any priority
    /// bid. An empty map at +0x888 is distinct from an absent user.
    pub fn authorize_order_builder(
        &self,
        user: Address,
        builder: &Builder,
        accounts: &OrderAccounts<'_>,
    ) -> Result<Address, OrderError> {
        self.authorize_builder_fee(user, builder, accounts, 100)
    }

    pub(crate) fn authorize_builder_fee(
        &self,
        user: Address,
        builder: &Builder,
        accounts: &OrderAccounts<'_>,
        cap: u64,
    ) -> Result<Address, OrderError> {
        let owner = accounts.owner(user)?;
        if builder.fee > cap {
            return Err(OrderError::Status(0x13a));
        }
        accounts.validate_shares(builder)?;
        let approved = self
            .builder_approvals
            .get(&owner)
            .ok_or(OrderError::Status(0x139))?;
        if builder.fee > approved.get(&builder.builder).copied().unwrap_or(0) {
            return Err(OrderError::Status(0x139));
        }
        Ok(owner)
    }

    /// Prepare the batch including builder checks. A positive bid reaches
    /// the caller's priority check once with the same resolved account.
    pub fn prepare_perp_orders(
        &self,
        batch: &Batch,
        context: &OrderContext,
        accounts: &OrderAccounts<'_>,
        priority_check: impl FnOnce(Address, &[PerpOrder], u32) -> Result<(), OrderError>,
    ) -> Result<Vec<PerpOrder>, OrderError> {
        self.prepare_perp_batch(batch, context, |rows, builder, bid| {
            let owner = if let Some(builder) = builder {
                self.authorize_order_builder(context.user, builder, accounts)?
            } else {
                accounts.owner(context.user)?
            };
            if bid != 0 {
                priority_check(owner, rows, bid)?;
            }
            Ok(())
        })
    }
}
