use crate::users::{Exchange, User};
use errm::Error;
use std::collections::BTreeSet;
/// One further builder that takes a part of the fee: weight, address (stride 32).
#[derive(Clone)]
pub struct BuilderShare { pub share: u64, pub user: User }
const MAX_SHARES: usize = 5;
const MAX_TOTAL: u64 = 100_000;
#[inline(never)]
pub fn check_shares(builder: User, shares: &[BuilderShare], exchange: &Exchange) -> Result<(), Error> {
    if shares.is_empty() { return Ok(()); }
    if shares.len() > MAX_SHARES { return Err(Error::E317); }
    let mut seen = BTreeSet::new();
    seen.insert(builder);
    let mut total = 0u64;
    for BuilderShare { share, user } in shares {
        if *share == 0 { return Err(Error::E318); }
        total = total.checked_add(*share).ok_or(Error::E318)?;
        if total > MAX_TOTAL { return Err(Error::E318); }
        if !seen.insert(*user) { return Err(Error::E319); }
        if !exchange.knows_user(user) { return Err(Error::E320); }
    }
    Ok(())
}
