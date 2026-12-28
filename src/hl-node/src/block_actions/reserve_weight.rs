//! `reserveRequestWeight` (router arm 66): the end of `0x2c0b5a0` and the charge
//! `0x2c69b70`, in their order (`RE-010-i3924-reserve-request-weight-blocks`).
//! Both start after the checks that every action has.
use super::*;

/// `0x2c69c03`, for each request, in units of 10^-6 USD.
const COST: u64 = 500;
/// Of the weight at `0x2c0b8b8`, and of what it costs at `0x2c69c2a`.
const LIMIT: u64 = STAKING_LIMIT;
const TAG_LIMIT: u16 = TAG_STAKING_LIMIT;
const TAG_NOT_ENOUGH: u16 = 0x35;

#[derive(Clone, Copy, Debug)]
pub(super) struct Request {
    pub weight: u64,
    /// Who gets the weight, if not the signer.
    pub beneficiary: Option<Address>,
}

/// Whether #115 has a row for `user` at `+0x968`, or `None` if that is not known. 105 calls insert one: 22 of
/// `0x26f6bd0`, and 83 of `0x582c250` in the copy of the code that runs the blocks. `rows.tsv` of the packet has
/// the reason of each. hl-node records the charge of an action, each counted move and a new sub-account
/// (`0x285d0bd`). An older ledger can have a sub-account without its row. An account with the mark of a deposit
/// has one too (`0x2c01127`). The calls that are not recorded are for users with a perpetual or a spot account.
/// None is for stake, a validator, the fees of a builder, the EVM or a system address. Both are inferred.
fn has_row(state: &State<'_>, user: &Address) -> Result<Option<bool>, String> {
    if state.sub_accounts.owner(user).is_some() || state.l1_validators.unpaid.contains(user) {
        return Ok(Some(true));
    }
    let has_account = state.has_account(user)?;
    Ok(state.coverage.has_row(state.claims, state.replay, user).filter(|&row| row || !has_account))
}

/// The signer pays, and a refusal changes nothing. The outer error refuses the block.
pub(super) fn run(state: &mut State<'_>, payer: Address, request: Request) -> Result<ActionResult, String> {
    let Request { weight, beneficiary } = request;
    if weight >= LIMIT {
        return Ok(ActionResult::Rejected(TAG_LIMIT));
    }
    // `0x2c69be1`
    let user = beneficiary.unwrap_or(payer);
    match has_row(state, &user)? {
        Some(true) => {}
        Some(false) => return Ok(ActionResult::Rejected(action_dispatch::checks::MISSING_USER)),
        None => return Err("whether #115 has a row for the user of this weight is not known".into()),
    }
    let Some(cost) = weight.checked_mul(COST).filter(|&cost| cost < LIMIT) else {
        return Ok(ActionResult::Rejected(TAG_LIMIT));
    };
    let house = main_dex(&mut state.venue.ex)?;
    if usd::withdrawable(house, payer)? < cost {
        return Ok(ActionResult::Rejected(TAG_NOT_ENOUGH));
    }
    // `0x447db40` and `0x4479590` run for a cost of 0 too, and make the accounts that they do not find.
    let cost = cost as i64;
    let balance = &mut house.funding.accounts.entry(payer).or_default().cross_balance;
    *balance = balance.saturating_sub(cost);
    state.venue.post_fee(cost)?;
    state.replay.reserve(user, weight);
    Ok(ActionResult::Applied)
}
