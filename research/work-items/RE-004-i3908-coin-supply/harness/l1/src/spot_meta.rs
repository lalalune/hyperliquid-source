//! Coin supply without the holders that do not circulate, node #115 0x3c47b60. Names inferred.
use crate::{error::Error, qtys::Wei, spot::*, staking::Staking};
use std::collections::BTreeSet;
#[repr(C)]
pub struct TokenInfo {
    pub head: [u64; 32],
    pub non_circulating_users: BTreeSet<Address>,
    pub tail: [u64; 8],
}
#[repr(C)]
pub struct SpotMeta {
    pub universe: [u64; 3],
    pub tokens: Vec<TokenInfo>,
}
const _: () = assert!(std::mem::size_of::<TokenInfo>() == 0x158);
pub struct Supply {
    pub users: Vec<(Address, u64)>,
    pub max: u64,
    pub total: u64,
    pub circulating: u64,
    pub fund: u64,
}
impl Address {
    #[inline]
    pub fn system(token: u64) -> Self {
        let t = token.to_be_bytes();
        let mut a = [0; 20];
        a[12..].copy_from_slice(&t);
        a[0] = 0x32;
        Address(a)
    }
}
/// The burn address ending in `dead`.
const DEAD: Address = Address([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad]);
impl SpotMeta {
    #[inline]
    pub fn token(&self, token: u64) -> &TokenInfo {
        self.tokens.get(token as usize).unwrap()
    }
    pub fn supply(&self, token: u64, spot: &SpotClearinghouse, staking: &Staking) -> Result<Supply, Error> {
        let info = self.token(token);
        let mut max = spot.max_supply.get(&token).copied().unwrap_or(0);
        let total = max.saturating_sub(spot.future.get(&token).copied().unwrap_or(0));
        let mut users = Vec::new();
        let holders = info
            .non_circulating_users
            .iter()
            .copied()
            .chain([Address([0; 20]), DEAD])
            .chain(spot.system_address(token));
        let native = spot.native == Some(token);
        let mut sum = 0u64;
        for user in holders {
            let mut amount = spot.balance(&user, &token).total;
            if native {
                let s = staking.summary(user);
                for x in [s.delegated, s.undelegated, s.pending] {
                    let Some(a) = amount.checked_add(x) else { return Err(Error::Overflow) };
                    amount = a;
                }
            }
            if amount != 0 {
                let Some(s) = sum.checked_add(amount) else { return Err(Error::Overflow) };
                sum = s;
                users.push((user, amount));
            }
        }
        let mut circulating = total.saturating_sub(sum);
        if token == 1 {
            let Some(m) = max.checked_add(40_000_000_000_000) else {
                return Err(Error::Overflow);
            };
            max = m;
        }
        let mut fund = 0;
        if native {
            fund = if staking.fund_on { staking.fund } else { 0 };
            circulating = (Wei(circulating) - Wei(fund)).0;
        }
        Ok(Supply {
            users,
            max,
            total,
            circulating,
            fund,
        })
    }
}
