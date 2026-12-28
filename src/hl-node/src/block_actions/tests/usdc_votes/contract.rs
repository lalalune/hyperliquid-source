// SPDX-License-Identifier: MIT
//! RE-010 #3912. Lowercase l changes the token zero contract.
use super::*;
use crate::l1_to_evm::EvmContract;
use action_wire::user::nested::global::BbAddress;
use clearinghouse::spot_clearinghouse::SpotTokenSpec;

const CONTRACTS: &str =
    include_str!("../../../../../../research/work-items/RE-010-i3912-exchange-receivers-115/contract.tsv");
const ZERO: Address = [0; 20];

fn address(index: u8) -> Address {
    match index {
        0..=2 => [index * 17; 20],
        3 | 4 => std::array::from_fn(|i| i as u8 + 1 + u8::from(index == 4 && i == 19)),
        5 => std::array::from_fn(|i| if i == 19 { 255 } else { 0 }),
        _ => panic!("unknown test address"),
    }
}

fn tokens(special: &str) -> Vec<SpotTokenSpec> {
    ["USDC", "ABC"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| SpotTokenSpec {
            name: if special == i.to_string() { "HYPE" } else { name }.into(),
            sz_decimals: 2,
            wei_decimals: 8,
        })
        .collect()
}

fn set(index: u8) -> UpperBb {
    UpperBb::LowerL(BbAddress { a: address(index) })
}

#[test]
fn contract_sequences_in_the_block_ledger() {
    let contract = |idx, extra_decimals| EvmContract { address: address(idx), extra_decimals };
    let balance = |total, hold| SpotBalance { total, hold, entry_ntl: 99 };
    let mut l = setup(None);
    let mut count = 0;
    for line in CONTRACTS.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let value = |i: usize| f[i].parse::<u64>().unwrap();
        let step = value(6);
        let system = if f[0] == "0" { usd::NATIVE_SYSTEM } else { usd::prefixed(0x20, 0) };
        if step == 0 {
            l = setup(Some(L1ToEvm {
                usdc_stopped: true,
                usdc_limit: value(4),
                contracts: [(0, contract(1, 3)), (1, contract(2, 3))].into(),
                highest_rest: U256([1, 2, 3, 4]),
                put: [(USER, 27)].into(),
                ..Default::default()
            }));
            l.spot.tokens = tokens(f[0]);
            for (who, row) in [(system, balance(value(1), value(2))), (ZERO, balance(value(3), 0))] {
                l.spot.user_states.insert(who, [(0, row), (1, balance(42, 3))].into());
            }
        }
        let mut expected = l.l1_to_evm.clone().unwrap();
        let second = step * 3 + 1;
        let idx = f[5].as_bytes()[step as usize] - b'0';
        assert_eq!(vote(&mut l, second, set(idx), [1; 20]), APPLIED);
        let bytes = GlobalVote::BB(set(idx)).encode(ContainerMode::Array).unwrap();
        let choice = Choice::decode(&bytes).unwrap();
        let time = START + (second + 1) * 1000;
        assert_eq!(at(&mut l, time, vec![([2; 20], time, Step::VoteGlobal(choice))]), [APPLIED]);
        assert_eq!(l.l1_to_evm.as_ref(), Some(&expected));
        l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
        let result = match f[7] {
            "ee" => ActionResult::Rejected(0xee),
            "1a2" => APPLIED,
            _ => panic!("{line}"),
        };
        assert_eq!(vote(&mut l, second + 2, set(idx), listed()), result, "{line}");
        assert_eq!(l.freeze, Freeze::default(), "{line}");
        expected.usdc_limit = value(9);
        expected.contracts.insert(0, contract(f[13].parse().unwrap(), f[14].parse().unwrap()));
        l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
        assert_eq!(l.l1_to_evm.as_ref(), Some(&expected), "{line}");
        for (who, row) in [(system, balance(value(10), value(11))), (ZERO, balance(value(12), 0))] {
            assert_eq!(l.spot.user_balance(&who, 0), row, "{line}");
            assert_eq!(l.spot.user_balance(&who, 1), balance(42, 3), "{line}");
        }
        count += 1;
    }
    assert_eq!(count, 114);
}

#[test]
fn first_contract_keeps_the_stop_from_uppercase_l() {
    let mut l = setup(None);
    l.spot.tokens = tokens("-1");
    for (i, signer) in [[1; 20], listed(), [2; 20]].into_iter().enumerate() {
        assert_eq!(vote(&mut l, i as u64 + 1, UpperBb::UpperL(true), signer), APPLIED);
    }
    assert!(l.l1_to_evm.is_none() && l.freeze.withdrawals_stopped);
    for (i, signer) in [[1; 20], listed(), [2; 20]].into_iter().enumerate() {
        assert_eq!(vote(&mut l, i as u64 + 4, set(3), signer), APPLIED);
    }
    let state = l.l1_to_evm.unwrap();
    assert!(state.usdc_stopped && !l.freeze.withdrawals_stopped);
    assert_eq!(state.usdc_limit, i64::MAX as u64);
    assert_eq!(state.contracts[&0], EvmContract { address: address(3), extra_decimals: -2 });
    assert_eq!(l.spot.user_balance(&usd::prefixed(0x20, 0), 0).total, state.usdc_limit);
}

#[test]
fn the_contract_is_shared_with_spot_deploy_but_the_request_is_separate() {
    let mut l = setup(None);
    l.spot.tokens = tokens("-1");
    l.deployment = with_spot_orders().deployment;
    let market = l.deployment.as_mut().unwrap().spot_market.as_mut().unwrap();
    let records = market.records.get_or_insert_default();
    records.evm_contracts.insert(1, address(2));
    records.evm_requests.insert(1, (address(3), 4));
    for (round, (index, result)) in
        [(2, ActionResult::Rejected(0xee)), (3, APPLIED), (0, APPLIED)].into_iter().enumerate()
    {
        let second = round as u64 * 3 + 1;
        assert_eq!(vote(&mut l, second, set(index), [1; 20]), APPLIED);
        assert_eq!(vote(&mut l, second + 1, set(index), [2; 20]), APPLIED);
        assert_eq!(vote(&mut l, second + 2, set(index), listed()), result);
        l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
        if round == 0 {
            assert!(l.l1_to_evm.is_none());
        }
    }
    let records = l.deployment.unwrap().spot_market.unwrap().records.unwrap();
    assert_eq!(records.evm_contracts, [(0, address(3)), (1, address(2))].into());
    assert_eq!(records.evm_requests, [(1, (address(3), 4))].into());
    let state = l.l1_to_evm.unwrap();
    assert_eq!(state.usdc_limit, 0);
    assert_eq!(state.contracts[&0].address, address(3));
}

#[test]
fn setting_a_missing_token_has_no_action_status() {
    let mut l = setup(None);
    l.spot.tokens.clear();
    for (i, signer) in [[1; 20], listed(), [2; 20]].into_iter().enumerate() {
        assert_eq!(vote(&mut l, i as u64 + 1, set(0), signer), APPLIED);
    }
    assert!(l.l1_to_evm.is_none());
    assert_eq!(vote(&mut l, 4, set(3), [1; 20]), APPLIED);
    assert_eq!(vote(&mut l, 5, set(3), listed()), APPLIED);
    let mut bytes = encode(set(3));
    let choice = Choice::decode(&bytes).unwrap();
    bytes.pop();
    assert!(Choice::decode(&bytes).is_none());
    let now = START + 6000;
    let result = try_at(&mut l, now, vec![([2; 20], now, Step::VoteGlobal(choice))]);
    assert_eq!(result.unwrap_err(), "action 0: BB(l): MissingTokenZero");
    assert!(l.l1_to_evm.is_none());
}
