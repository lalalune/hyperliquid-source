//! Selected order path at #115 0x2894aee..0x2894df3 and its two siblings.
use super::{GridQuantities, NotionalError};
use crate::{
    Ntl, PerpAsset, PerpMeta, Px, Side, is_builtin_margin_table_id, quantity_source::SPECIAL,
};
use std::collections::{BTreeMap, VecDeque};

/// Logical projection of the +24 byte of each tier value. Tree key order
/// and deque insertion order can select different first rows.
pub enum TierRows {
    Tree(BTreeMap<u64, u8>),
    Ring(VecDeque<(u64, u8)>),
}

/// The +24 u32 in each 32-byte asset row is a table ID. Keep that column
/// separate from the public metadata's max_leverage field.
pub struct MarginTables<'a> {
    pub ids: &'a [u32],
    pub custom: &'a BTreeMap<u32, TierRows>,
}

impl MarginTables<'_> {
    fn limit(&self, asset: PerpAsset, owner: &[u8; 20], factor: u64) -> Result<Ntl, NotionalError> {
        let id = *self
            .ids
            .get(asset.split().1 as usize)
            .ok_or(NotionalError::MissingTableId(asset))?;
        // 0x3c43150 selects the built-ins before probing custom storage.
        // Built-in zero is empty, while a custom miss is exceptional.
        let first = if is_builtin_margin_table_id(id) {
            (id != 0).then_some(id as u8)
        } else {
            match self
                .custom
                .get(&id)
                .ok_or(NotionalError::MissingTable(id))?
            {
                TierRows::Tree(rows) => rows.first_key_value().map(|(_, v)| *v),
                TierRows::Ring(rows) => rows.front().map(|(_, v)| *v),
            }
        };
        let base: u64 = match first.unwrap_or_default() {
            25.. => 30_000_000_000_000,
            20.. => 5_000_000_000_000,
            10.. => 2_000_000_000_000,
            _ => 500_000_000_000,
        };
        let scale = if SPECIAL.contains(owner) { 3 } else { 1 };
        Ok(Ntl(base.saturating_mul(scale).saturating_mul(factor)))
    }
}

impl PerpMeta {
    /// After grid conversion and account checks, through the last limit
    /// tick check. The selector is read only for a plain order. Zero lots
    /// bypass tier resolution but still require a valid limit tick.
    pub fn check_order_prices(
        &self,
        asset: PerpAsset,
        order: GridQuantities,
        oracle: Px,
        route: PriceRoute,
        tables: &MarginTables<'_>,
    ) -> Result<(), NotionalError> {
        self.sz_decimals(asset).map_err(NotionalError::Metadata)?;
        let factor = match (order.trigger, route.plain_selector) {
            (Some(_), _) | (None, 0 | 2) => 10,
            (None, 1 | 3) => 1,
            (None, other) => return Err(NotionalError::InvalidSelector(other)),
        };
        if let Some(inputs) = self.notional_inputs(asset, order, oracle, route.market_trigger)? {
            inputs.try_check(|| tables.limit(asset, &route.owner, factor))?;
        }
        if order.limit.raw() > 1_000_000_000_000_000
            || order.limit.raw()
                % self
                    .price_divisor(asset, order.limit)
                    .map_err(NotionalError::Metadata)?
                != 0
        {
            return Err(NotionalError::InvalidLimit);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PriceRoute {
    pub owner: [u8; 20],
    pub plain_selector: u8,
    pub market_trigger: Option<Side>,
}
