//! #3912. Vote iii and ppp share the input conversion at 0x46c73f0.
//! Only the destination of 0x38b7c70 differs.
use super::{reject, DispatchError, Exchange, GlobalActionError};
use crate::hard_policy::MAX_TEXT_LEN;
use action_dispatch::{l1_vote::token_name_valid, selection::HandlerContext};
use dex_registry::registry::Pdi;
use l1_shared::decimal_scaler::scale_nonzero_w2;
use node115_assets::{PerpAsset, PerpMeta, PerpNameLookupError, Px, Token};
use std::collections::BTreeMap;

pub(super) fn apply(
    meta: &PerpMeta,
    prices: &mut BTreeMap<PerpAsset, Px>,
    rows: &[(&str, Option<&str>)],
) -> Result<(), GlobalActionError> {
    let changes = validate(meta, rows, |asset, value| {
        if value.len() > MAX_TEXT_LEN {
            return Err(reject(0x158));
        }
        let decimal = HandlerContext::decimal(value).map_err(|error| match error {
            DispatchError::Rejected(status) => reject(status),
            _ => GlobalActionError::Unsupported,
        })?;
        let digits = meta
            .px_decimals(asset)
            .map_err(|_| GlobalActionError::Unsupported)?;
        Ok(Px(scale_nonzero_w2(decimal, digits).map_err(reject)?))
    })?;
    merge(prices, changes);
    Ok(())
}

impl Exchange {
    // #115 0x2bf9e20, 0x54dda00, 0x54de500. Search the token rows in
    // order, then inspect only the first pair quoted in token zero.
    pub(super) fn apply_oracle_links<'a>(
        &mut self,
        rows: &[(&str, Option<&str>)],
        mut token_name: impl FnMut(usize) -> &'a [u8],
    ) -> Result<(), GlobalActionError> {
        let main = self
            .dex_registry
            .get(Pdi::MAIN)
            .map_err(|_| GlobalActionError::MissingMain)?;
        let changes = validate(&main.clearinghouse.perp_meta, rows, |_, value| {
            if !token_name_valid(value.as_bytes()) {
                return Err(reject(0xfb));
            }
            let index = (0..self.spot_meta.tokens.len())
                .find(|&i| token_name(i) == value.as_bytes())
                .ok_or_else(|| reject(0xfa))?;
            let pairs = self.vote_spot_pairs(Token(index as u64))?;
            let pair = self
                .direct_quote_pair(pairs)?
                .ok_or_else(|| reject(0x195))?;
            // The classifier at 0x3c49e70 reads the selected pair's base.
            let base = self.spot_meta.universe[pair.0 as usize].base;
            if self.spot_orders.classified.contains(&base)
                || self.spot_orders.token_outcomes.contains_key(&base)
            {
                return Err(reject(0x195));
            }
            Ok(pair)
        })?;
        merge(&mut self.main_for_vote()?.prices.psro, changes);
        Ok(())
    }
}

fn validate<T>(
    meta: &PerpMeta,
    rows: &[(&str, Option<&str>)],
    mut resolve: impl FnMut(PerpAsset, &str) -> Result<T, GlobalActionError>,
) -> Result<BTreeMap<PerpAsset, Option<T>>, GlobalActionError> {
    if rows.len() > 10_000 {
        return Err(reject(0x158));
    }
    let mut changes = BTreeMap::new();
    for &(name, text) in rows {
        if name.len() > MAX_TEXT_LEN {
            return Err(reject(0x158));
        }
        let asset = meta.asset_by_name(name).map_err(|e| match e {
            PerpNameLookupError::UnknownName(_) => reject(0x68),
            PerpNameLookupError::IndexOverflow => GlobalActionError::Unsupported,
        })?;
        changes.insert(asset, text.map(|s| resolve(asset, s)).transpose()?);
    }
    Ok(changes)
}

fn merge<T>(map: &mut BTreeMap<PerpAsset, T>, changes: BTreeMap<PerpAsset, Option<T>>) {
    // Every input must validate before the first edit, even for removal.
    for (asset, entry) in changes {
        if let Some(value) = entry {
            map.insert(asset, value);
        } else {
            map.remove(&asset);
        }
    }
}
