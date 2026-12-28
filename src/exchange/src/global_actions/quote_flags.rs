//! #3912. Token flags at 0x2bedcb0 and the price refresh at 0x2bec9d0.
use super::{check_token_flags, membership, reject, Exchange, GlobalActionError};
use dex_registry::registry::Pdi;
use node115_assets::{meta::TokenScaleParameters, SpotAsset, Token};
use GlobalActionError::Unsupported;

impl Exchange {
    // The token's stored list determines priority, even when a different
    // ordering of the same pairs appears in the universe.
    pub(super) fn vote_spot_pairs(&self, token: Token) -> Result<&[SpotAsset], GlobalActionError> {
        if token.0 >= self.spot_meta.tokens.len() as u64 {
            return Err(Unsupported);
        }
        Ok(self
            .spot_orders
            .token_pairs
            .get(&token)
            .map_or(&[], Vec::as_slice))
    }

    pub(super) fn direct_quote_pair(
        &self,
        pairs: &[SpotAsset],
    ) -> Result<Option<SpotAsset>, GlobalActionError> {
        for &asset in pairs {
            let pair = self
                .spot_meta
                .universe
                .get(asset.0 as usize)
                .ok_or(Unsupported)?;
            if pair.quote == Token(0) {
                return Ok(Some(asset));
            }
        }
        Ok(None)
    }

    // 0x3bf61d0. Indexed outcomes need the question and opposite-book
    // records in AccountState, which apply_global does not receive.
    fn vote_quote_price(&self, token: Token) -> Result<u64, GlobalActionError> {
        if token == Token(0) {
            return Ok(1);
        }
        let spot = &self.spot_orders;
        if spot.token_outcomes.contains_key(&token) {
            return Err(Unsupported);
        }
        let read = |asset: SpotAsset| {
            let pair = self
                .spot_meta
                .universe
                .get(asset.0 as usize)
                .ok_or(Unsupported)?;
            if spot.token_outcomes.contains_key(&pair.base) {
                return Err(Unsupported);
            }
            Ok(spot.reference(asset))
        };
        let pairs = self.vote_spot_pairs(token)?;
        if let Some(asset) = self.direct_quote_pair(pairs)? {
            return read(asset);
        }
        let Some(&first) = pairs.first() else {
            return Ok(0);
        };
        // The direct scan has already checked every index in this list.
        let quote = self.spot_meta.universe[first.0 as usize].quote;
        let Some(other) = self.direct_quote_pair(self.vote_spot_pairs(quote)?)? else {
            return Ok(0);
        };
        self.spot_meta
            .scaled_product(first, read(other)?, read(first)?)
            .map_err(|_| Unsupported)
    }

    pub(super) fn apply_quote_flags(
        &mut self,
        rows: &[(u64, bool)],
    ) -> Result<(), GlobalActionError> {
        let special = self.end_state.special_token;
        check_token_flags(rows, self.spot_meta.tokens.len() as u64, special)?;
        for &(key, enable) in rows {
            if enable
                && self
                    .direct_quote_pair(self.vote_spot_pairs(Token(key))?)?
                    .is_none()
            {
                return Err(reject(0xfa));
            }
        }

        // Stage the refresh so an unavailable price route cannot leave
        // a partially applied vote. A zero quote preserves the old entry.
        let mut extra = self.global_settings.ww.clone();
        for &(key, enable) in rows {
            membership(&mut extra, key, enable);
        }
        extra.extend(special);
        let active = self
            .spot_orders
            .quote_halted
            .iter()
            .filter_map(|(&key, &halted)| (!halted).then_some(key));
        let mut updates = Vec::new();
        for token in active.chain(extra.iter().copied().map(Token)) {
            let price = self.vote_quote_price(token)?;
            if price == 0 {
                continue;
            }
            if token != Token(0) {
                let zero = self.spot_meta.tokens.first().ok_or(Unsupported)?;
                let row = &self.spot_meta.tokens[token.0 as usize];
                zero.wei_decimals
                    .checked_sub(row.sz_decimals)
                    .ok_or(Unsupported)?;
            }
            updates.push((token, price));
        }

        // All DEX rows use the refreshed parameters, including Main.
        let parameters = TokenScaleParameters::Large(
            self.token_prices
                .iter()
                .chain(updates.iter().map(|(k, v)| (k, v)))
                .map(|(token, &price)| (token.0, price))
                .collect(),
        );
        let mut scales = Vec::with_capacity(self.dex_registry.len());
        for index in 0..self.dex_registry.len() {
            let row = self.dex_registry.get(Pdi(index)).map_err(|_| Unsupported)?;
            let price = self
                .spot_meta
                .token_scale_clamped(row.clearinghouse.quote_token, 1_000_000_000, &parameters)
                .map_err(|_| Unsupported)?;
            scales.push(price as f64 / 1e9);
        }
        self.global_settings.ww = extra;
        self.token_prices.extend(updates);
        for (index, scale) in scales.into_iter().enumerate() {
            let row = self
                .dex_registry
                .get_mut(Pdi(index))
                .expect("validated DEX slot");
            row.clearinghouse.hip3_fee_price = Some(scale);
        }
        Ok(())
    }
}
