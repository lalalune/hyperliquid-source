//! 0x2a83ae0: token, wei and ntl of a transfer that `user` may make in one dex.
use l1::error::Error;
use l1::qtys::{Ntl, Usd, Wei};
use l1::Address;
use st::State;

/// Tags 0, 1 and 2. The first two carry an amount.
#[derive(Clone, Copy)]
pub enum Amount {
    Spot(Usd),
    Perp(Usd),
    All,
}

pub struct Transfer {
    pub token: usize,
    pub wei: Wei,
    pub ntl: Ntl,
}

/// - 0x15: the user has a row in the account map, and the collateral token is not 0 or the flag of the row is false;
/// - 0x106: 100 * amount does not fit 64 bits, or the spot check 0x3bf4fa0 refuses it;
/// - 0x34: the available balance 0x446bdd0 is below the amount.
#[inline(never)]
pub fn transfer(state: &State, dex: usize, user: &Address, amount: Amount) -> Result<Transfer, Error> {
    let dex = state.perps.get(dex);
    let token = dex.collateral;
    if let Some(flag) = state.account_flag(user) {
        if token != 0 || !flag {
            return Err(Error::Active);
        }
    }
    let ntl = match amount {
        Amount::All => dex.net_value(*user, 2),
        Amount::Spot(usd) | Amount::Perp(usd) => usd.into(),
    };
    let Some(wei) = ntl.to_wei() else { return Err(Error::TooLarge) };
    match amount {
        Amount::All => {}
        Amount::Perp(usd) => {
            if !dex.covers(user, usd) {
                return Err(Error::Short);
            }
        }
        Amount::Spot(_) => {
            if !state.spot.covers(user, token, wei) {
                return Err(Error::TooLarge);
            }
        }
    }
    Ok(Transfer { token, wei, ntl })
}
