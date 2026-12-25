//! Spot deploy action that turns on freezing for a token.
use crate::error::{Error, Status};
use crate::exchange::Exchange;
use crate::spot_meta::QuoteStatus;
use std::collections::BTreeSet;

#[cfg(not(feature = "other_kind"))]
const ENABLED: QuoteStatus = QuoteStatus::Enabled;
/// Control build only.
#[cfg(feature = "other_kind")]
const ENABLED: QuoteStatus = QuoteStatus::Aligned;

impl<P> Exchange<P> {
    #[inline(never)]
    pub fn enable_freeze(&mut self, token: usize) -> Status {
        if let Err(e) = self.spot.check_before_genesis(token) {
            if token >= self.spot.meta.tokens.len() {
                return Err(Error::Token);
            }
            if self.spot.meta.flag(token).is_none_or(|x| x == ENABLED) {
                return Err(e);
            }
        }
        let Some(t) = self.spot.meta.token_mut(token) else {
            return Err(Error::Frozen);
        };
        t.frozen = Some(BTreeSet::new());
        Ok(())
    }
}
