// SPDX-License-Identifier: MIT
//! RE-010 #3912. BB(i), BB(b), BB(L), BB(o) and BB(l) from the action reader to the transfer ledger.
mod contract;
mod stop;

use super::*;
use action_wire::user::nested::global::{GlobalVote, UpperBb};
use action_wire::user::ContainerMode;
use evm::u256::U256;

const CHAIN: ChainName = ChainName::Testnet;
const CASES: &str = include_str!("../../../../../research/work-items/RE-010-i3912-exchange-receivers-115/held.tsv");

fn listed() -> Address {
    exchange::global_vote::listed_addresses(CHAIN as u8)[0]
}

fn setup(state: Option<L1ToEvm>) -> Ledgers {
    let mut l = with_owner();
    l.l1_validators = three_validators();
    for user in [listed(), [1; 20], [2; 20]] {
        l.spot.user_states.entry(user).or_default();
    }
    l.l1_to_evm = state;
    l
}

fn encode(choice: UpperBb) -> Vec<u8> {
    GlobalVote::BB(choice).encode(ContainerMode::Map).unwrap()
}

fn vote(l: &mut Ledgers, second: u64, choice: UpperBb, signer: Address) -> ActionResult {
    let time = START + second * 1_000;
    let bytes = encode(choice);
    let body = NamedAction::parse(&bytes).unwrap();
    let step = plan_step(&bytes, &body, CHAIN, l).unwrap();
    at(l, time, vec![(signer, time, step)]).remove(0)
}

fn rows(text: &str) -> Vec<(Address, u64)> {
    text.split(',')
        .filter(|s| *s != "-")
        .map(|s| {
            let (user, amount) = s.split_once('=').unwrap();
            ([user.parse().unwrap(); 20], amount.parse().unwrap())
        })
        .collect()
}

#[test]
fn subtract_held_checks_the_whole_proposal_after_quorum() {
    let mut count = 0;
    for line in CASES.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let mut expected = L1ToEvm {
            highest_rest: U256([1, 2, 3, 4]),
            usdc_stopped: true,
            put: rows(f[0]).into_iter().collect(),
            ..Default::default()
        };
        let mut l = setup(Some(expected.clone()));
        let input = rows(f[1]);
        let reversed = UpperBb::I(input.iter().copied().rev().collect());
        assert_eq!(vote(&mut l, 1, reversed, [1; 20]), APPLIED);
        assert_eq!(vote(&mut l, 2, UpperBb::I(input.clone()), [2; 20]), APPLIED);
        assert_eq!(l.l1_to_evm.as_ref(), Some(&expected));
        l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
        let result = match f[2] {
            "1a2" => APPLIED,
            "154" => ActionResult::Rejected(0x154),
            _ => panic!("{line}"),
        };
        assert_eq!(vote(&mut l, 3, UpperBb::I(input), listed()), result, "{line}");
        expected.put = rows(f[6]).into_iter().collect();
        assert_eq!(l.l1_to_evm.as_ref(), Some(&expected), "{line}");
        assert_eq!(Ledgers::decode(CHAIN, &l.encode()).unwrap().l1_to_evm, Some(expected));
        count += 1;
    }
    assert_eq!(count, 24);
}

#[test]
fn reset_clears_all_four_limbs_and_cancels_competing_proposals() {
    let mut state = L1ToEvm {
        highest_rest: U256([1, 2, 3, 4]),
        put: [([1; 20], 10), ([3; 20], 1)].into(),
        usdc_stopped: true,
        ..Default::default()
    };
    let mut l = setup(Some(state.clone()));
    let other = || UpperBb::I(vec![([1; 20], 4)]);
    assert_eq!(vote(&mut l, 1, other(), [1; 20]), APPLIED);
    assert_eq!(vote(&mut l, 2, UpperBb::B, [1; 20]), APPLIED);
    assert_eq!(vote(&mut l, 3, UpperBb::B, [2; 20]), APPLIED);
    assert_eq!(l.l1_to_evm.as_ref(), Some(&state));
    l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
    assert_eq!(vote(&mut l, 4, UpperBb::B, listed()), APPLIED);
    state.highest_rest = U256::ZERO;
    assert_eq!(l.l1_to_evm.as_ref(), Some(&state));
    assert_eq!(vote(&mut l, 5, other(), listed()), APPLIED);
    assert_eq!(vote(&mut l, 6, other(), [2; 20]), APPLIED);
    assert_eq!(l.l1_to_evm.as_ref(), Some(&state));
    assert_eq!(vote(&mut l, 7, other(), [1; 20]), APPLIED);
    state.put.insert([1; 20], 6);
    assert_eq!(l.l1_to_evm.as_ref(), Some(&state));
}

#[test]
fn absent_state_and_invalid_maps() {
    let key = [7; 20];
    let mut duplicate = encode(UpperBb::I(vec![(key, 1), (key, 2)]));
    assert!(Choice::decode(&duplicate).is_none());
    duplicate.pop();
    assert!(Choice::decode(&duplicate).is_none());
    for (choice, status, inserted) in [
        (UpperBb::B, APPLIED, false),
        (UpperBb::I(vec![]), APPLIED, false),
        (UpperBb::I(vec![(key, u64::MAX)]), ActionResult::Rejected(0x154), false),
        (UpperBb::I(vec![(key, 1)]), APPLIED, true),
    ] {
        let mut l = setup(None);
        assert_eq!(vote(&mut l, 1, choice.clone(), [1; 20]), APPLIED);
        assert_eq!(vote(&mut l, 2, choice.clone(), listed()), APPLIED);
        assert!(l.l1_to_evm.is_none());
        assert_eq!(vote(&mut l, 3, choice, [2; 20]), status);
        let expected = inserted.then(|| L1ToEvm { put: [(key, 0)].into(), ..Default::default() });
        assert_eq!(l.l1_to_evm, expected);
    }
}
