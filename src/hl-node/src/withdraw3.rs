//! `withdraw3`: USDC leaves a perpetual balance for the bridge (`0x2c3edb0`).
//!
//! The decisions are those of `action_dispatch::withdraw`, and the evidence is in
//! `research/work-items/RE-011-node115-withdraw3`.

use std::collections::BTreeMap;

use action_wire::Address;
use bridge::Bridge2State;
use dex_registry::registry::Pdi;
use exchange::action_dispatch::withdraw::{self, AccountReader, Gate, Refusal, Withdrawal};

use crate::cum_ledger::{Move, Moves};
use crate::l1_validators::L1Validators;
use crate::trades::Venue;
use crate::usd;

const TAG_NOT_OPEN: u16 = 0x79;

/// The fields of a `withdraw3`.
#[derive(Debug)]
pub(crate) struct Request {
    pub destination: String,
    pub amount: String,
    pub time: u64,
}

/// The outer error refuses the block, and the inner one is a #115 tag. The fee is
/// the word at `+0x4c0` of the main DEX, and `latched` the byte at `+0x37da`. `last_sends` is shared with `usdSend`.
pub(crate) fn run(
    venue: &mut Venue,
    bridge: &mut Bridge2State,
    validators: &mut L1Validators,
    last_sends: &mut BTreeMap<Address, u64>,
    moves: &mut Moves,
    (fee, latched): (u64, bool),
    user: Address,
    Request { destination, amount, time }: &Request,
) -> Result<Result<(), u16>, String> {
    let house = &venue.dex_registry.get(Pdi(0)).map_err(|e| format!("{e:?}"))?.clearinghouse;
    let account = AccountReader {
        last_nonce: last_sends.get(&user).copied().unwrap_or(0),
        withdrawable: || usd::withdrawable(house, user),
    };
    let opening = venue.opening;
    let gate = Gate {
        // Only a time that the block has not reached is given, so `now` can stay zero.
        open_time: opening.not_before.map_or((0, 0, 0), |at| {
            let [date, seconds, nanos] = at.words();
            (date as i32, seconds, nanos)
        }),
        open_height: opening.from_height,
        height: opening.height,
        base_height: opening.initial_height,
        latched,
        latch_ignored: bridge.oaw,
        bridge_balance: bridge.bal,
        bridge_reserve: crate::global_votes::pair(&bridge.r).map(|(i, _)| i),
        fee,
        ..Gate::default()
    };
    let request = withdraw::Request { destination, amount, time: *time };
    let result = withdraw::check_with_balance(&request, &gate, account, validators.epoch().as_ref())?;
    let planned = match result {
        Ok(planned) => planned,
        Err(Refusal::NotOpen { .. }) => return Ok(Err(TAG_NOT_OPEN)),
        Err(Refusal::Other(error)) => return usd::tagged(Err(error)),
    };

    let Withdrawal { amount, net, destination, nonce, fee } = planned;
    let delta = i64::try_from(amount).map_err(|_| "amount out of range")?;
    let house = &mut venue.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?.clearinghouse;
    let balance = &mut house.funding.accounts.entry(user).or_default().cross_balance;
    *balance = balance.saturating_sub(delta);
    venue.share_fee(fee)?;
    // #115 panics if this fails. The checks above leave no way to it.
    bridge.request_withdrawal(user, destination, net, nonce).map_err(|e| format!("{e:?}"))?;
    last_sends.insert(user, nonce);
    validators.unpaid.remove(&user);
    // `0x2c3f2f1`, the amount with the fee.
    moves.push(Move::Usd(user, -delta));
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perp_ledger::PerpLedger;
    use clearinghouse::spot_clearinghouse::SpotClearinghouse;
    use node115_orderbook::Books;
    use global_constants::ChainName;

    const USER: Address = [1; 20];
    const TO: Address = [2; 20];

    /// `withdraw3` and `usdSend` need a later time than the last of either.
    #[test]
    fn a_withdrawal_shares_its_times_with_sends() {
        let mut perps = PerpLedger::default();
        perps.balances = [(USER, 9_000_000), (TO, 0)].into();
        let mut bridge = Bridge2State::new(ChainName::Testnet, [0; 20]);
        bridge.bal = 9_000_000;
        let (mut last, mut validators) = (BTreeMap::new(), L1Validators::default());
        perps
            .with_exchange(&mut Books::new(), |venue, _, _| {
                let text = || crate::engine::format_hex_20(&TO);
                let mut withdraw = |venue: &mut Venue, last: &mut _, time| {
                    let request = Request { destination: text(), amount: "1".into(), time };
                    run(venue, &mut bridge, &mut validators, last, &mut Vec::new(), (0, false), USER, &request)
                };
                let send = |venue: &mut Venue, last: &mut _, time| {
                    let house = &mut venue.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
                    let request = usd::Send { destination: text(), amount: "1".into(), time };
                    usd::send(house, &SpotClearinghouse::default(), last, &mut Vec::new(), None, (USER, false), &request)
                };
                assert_eq!(withdraw(venue, &mut last, 5), Ok(Ok(())));
                assert_eq!(send(venue, &mut last, 5), Ok(Err(0x5d)));
                assert_eq!(send(venue, &mut last, 6), Ok(Ok(0)));
                assert_eq!(withdraw(venue, &mut last, 6), Ok(Err(0x5d)));
                assert_eq!(withdraw(venue, &mut last, 7), Ok(Ok(())));
                Ok(())
            })
            .unwrap();
        assert_eq!((perps.balances[&USER], perps.balances[&TO], bridge.bal), (6_000_000, 1_000_000, 7_000_000));
        assert_eq!(last, [(USER, 7_000)].into());
    }

    #[test]
    fn refusal_precedes_a_fallible_withdrawable_read() {
        use crate::leverage::Choice;
        use crate::trades::Held;

        // A single cross lot at a positive mark overflows net value at i64::MAX.
        // The position, leverage and cash all load before the handler runs.
        let mut perps = PerpLedger::sample();
        perps.balances.insert(USER, i64::MAX);
        perps.leverages.insert((USER, 0), Choice { is_cross: true, leverage: 10, margin_table: 89 });
        perps.trading.as_mut().unwrap().hold(USER, 0, Held { size: 1, ..Held::default() });
        let mut bridge = Bridge2State::new(ChainName::Testnet, [0; 20]);
        bridge.bal = 9_000_000;
        let mut validators = L1Validators::default();
        validators.unpaid.insert(USER);
        let mut last = BTreeMap::from([(USER, 5_000)]);
        perps
            .with_exchange(&mut Books::new(), |venue, _, _| {
                let to = crate::engine::format_hex_20(&TO);
                let house = &venue.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
                let fault = usd::withdrawable(house, USER).unwrap_err();
                assert!(fault.contains("NetOverflow"));
                let mut withdraw = |destination: &str, amount: &str, time, fee| {
                    let request = Request { destination: destination.into(), amount: amount.into(), time };
                    run(venue, &mut bridge, &mut validators, &mut last, &mut Vec::new(), (fee, false), USER, &request)
                };
                assert_eq!(withdraw(&"x".repeat(101), "1", 5, 0), Ok(Err(0x158)));
                assert_eq!(withdraw(&to, "1", 5, 0), Ok(Err(0x5d)));
                assert_eq!(withdraw(&to, "0", 6, 0), Ok(Err(0x31)));
                assert_eq!(withdraw(&to, "10", 6, 0), Ok(Err(0x28)));
                assert_eq!(withdraw("bad", "1", 6, 0), Ok(Err(0xbb)));
                assert_eq!(withdraw(&to, "1", 6, 1_000_000), Ok(Err(0x5f)));
                assert_eq!(withdraw(&to, "1", 6, 999_999), Err(fault));
                Ok(())
            })
            .unwrap();
        assert_eq!(perps.balances[&USER], i64::MAX);
        assert!(validators.unpaid.contains(&USER));
        assert!(bridge.pending_withdrawals.is_empty());
        assert_eq!(bridge.bal, 9_000_000);
        assert_eq!(last[&USER], 5_000);
    }
}
