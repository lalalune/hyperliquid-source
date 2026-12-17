// SPDX-License-Identifier: MIT
use super::SpotClearinghouse;

// Only the second word is interpreted here.
pub type Market = [usize; 4];

#[repr(C)]
pub struct Record {
    pub prefix: [usize; 4],
    pub link: usize,
    pub suffix: [usize; 8],
}

// The context and unresolved callees are supplied together. A zero price
// word is sent through both calls on the indirect path before testing it.
pub trait PriceOps {
    fn price(&mut self, sc: &SpotClearinghouse, market: usize) -> u64;
    fn combine(&mut self, quote: u64, base: u64, market: usize, sc: &SpotClearinghouse) -> u64;
    fn value(
        &mut self,
        sc: &SpotClearinghouse,
        amount: u64,
        token: usize,
        px: u64,
        flag: bool,
    ) -> Option<u64>;
}

impl SpotClearinghouse {
    fn excluded(&self, token: usize) -> bool {
        let Some(key) = self.first.get(&token) else {
            return false;
        };
        self.second
            .get(key)
            .and_then(|id| self.records.get(id))
            .is_some_and(|record| record.link == *key)
    }

    fn direct_market(&self, token: usize) -> Option<usize> {
        self.tokens[token]
            .markets
            .iter()
            .copied()
            .find(|&market| self.markets[market][1] == 0)
    }

    // #115 0x3bf61d0. Keep indexing failures distinct from absent routes.
    #[inline(never)]
    pub fn token_px(&self, token: usize, ops: &mut dyn PriceOps) -> Option<std::num::NonZeroU64> {
        if token == 0 || self.excluded(token) {
            return None;
        }
        let word = if let Some(market) = self.direct_market(token) {
            ops.price(self, market)
        } else {
            let &first = self.tokens[token].markets.first()?;
            let quote = self.markets[first][1];
            let direct = self.direct_market(quote)?;
            let quote_px = ops.price(self, direct);
            let base_px = ops.price(self, first);
            ops.combine(quote_px, base_px, first, self)
        };
        std::num::NonZeroU64::new(word)
    }
}

#[cfg(test)]
mod tests;
