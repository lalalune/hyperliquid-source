//! First admission pass, 0x2c202b0. The two table dispatches operate on
//! copied 16-byte keys. Only the pair boundary receives an owned address.
use super::{Address, AdmissionKey, Market, Selection};

pub(super) trait FreezeLookup {
    fn token(&self, user: &Address, index: usize) -> bool;
    fn pair(&self, user: Address, index: usize) -> bool;
}

#[inline(always)]
pub(super) fn check<E>(
    state: &impl FreezeLookup,
    user: &Address,
    keys: &Selection,
    frozen: E,
) -> Result<(), E> {
    for &key in keys {
        let blocked = match key {
            AdmissionKey::Market(market) => match market {
                Market::Perp(_) => false,
                Market::Spot(i) => state.pair(*user, i),
            },
            AdmissionKey::Token(i) => state.token(user, i),
            AdmissionKey::Dex(_) | AdmissionKey::Outcome | AdmissionKey::Explicit(_) => false,
        };
        if blocked {
            return Err(frozen);
        }
    }
    Ok(())
}
