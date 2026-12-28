// SPDX-License-Identifier: MIT
//! RE-010 #3912. A single HyperEvm.ul controls both uses.
use super::*;
use crate::usdc_check::Comparison;

fn withdraw(l: &mut Ledgers, second: u64) -> ActionResult {
    l.perps.balances.insert(USER, 100_000_000);
    l.bridge.bal = 100_000_000;
    let time = START + second * 1_000;
    let destination = crate::engine::format_hex_20(&OWNER);
    let request = withdraw3::Request {
        destination,
        amount: "2".into(),
        time,
    };
    at(l, time, vec![(USER, time, Step::Withdraw3 { fee: 0, request })]).remove(0)
}

fn decide(l: &mut Ledgers, second: u64, choice: UpperBb) {
    assert_eq!(vote(l, second, choice.clone(), [1; 20]), APPLIED);
    assert_eq!(vote(l, second + 1, choice.clone(), [2; 20]), APPLIED);
    assert_eq!(vote(l, second + 2, choice, listed()), APPLIED);
}

#[test]
fn bridge_votes_change_the_usdc_switch_in_the_transfer_ledger() {
    let cases = include_str!("../../../../../../research/work-items/RE-011-i3917-bridge-switch-votes/oracle.tsv");
    let mut count = 0;
    for line in cases.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let choice = match f[0] {
            "L" => UpperBb::UpperL(f[1] == "1"),
            "o" => UpperBb::O(f[1] == "1"),
            _ => continue,
        };
        let mut l = setup(Some(L1ToEvm {
            usdc_stopped: f[2] == "1",
            ..Default::default()
        }));
        l.bridge.oaw = f[3] == "1";
        let before = l.l1_to_evm.clone();
        assert_eq!(vote(&mut l, 1, choice.clone(), [1; 20]), APPLIED);
        assert_eq!(vote(&mut l, 2, choice.clone(), [2; 20]), APPLIED);
        assert_eq!(l.l1_to_evm, before);
        assert_eq!(l.bridge.oaw, f[3] == "1");
        assert_eq!(vote(&mut l, 3, choice, listed()), APPLIED);
        let mut l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
        assert_eq!(l.l1_to_evm.as_ref().unwrap().usdc_stopped, f[6] == "1", "{line}");
        assert_eq!(l.bridge.oaw, f[7] == "1", "{line}");
        let stopped = f[6] == "1" && f[7] == "0";
        assert_eq!(
            withdraw(&mut l, 4),
            if stopped { ActionResult::Rejected(0x28) } else { APPLIED },
            "{line}"
        );
        count += 1;
    }
    assert_eq!(count, 16);
}

#[test]
fn settlement_failure_stops_withdrawals_until_the_same_switch_is_cleared() {
    let mut l = setup(Some(L1ToEvm::default()));
    l.l1_to_evm
        .as_mut()
        .unwrap()
        .settle_usdc(Comparison::Fails, &mut Vec::new());
    let mut l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
    assert_eq!(withdraw(&mut l, 1), ActionResult::Rejected(0x28));
    decide(&mut l, 2, UpperBb::O(true));
    assert_eq!(withdraw(&mut l, 5), APPLIED);
    assert!(l.l1_to_evm.as_ref().unwrap().usdc_stopped);
    decide(&mut l, 6, UpperBb::UpperL(false));
    assert!(!l.l1_to_evm.as_ref().unwrap().usdc_stopped);
    assert!(!l.bridge.oaw);
    assert_eq!(withdraw(&mut l, 9), APPLIED);
}

#[test]
fn a_bridge_stop_survives_adding_transfer_state() {
    for existing in [None, Some(L1ToEvm::default())] {
        let mut l = setup(existing);
        l.freeze.withdrawals_stopped = true;
        let mut l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
        decide(&mut l, 1, UpperBb::I(vec![([9; 20], 0)]));
        assert!(l.l1_to_evm.as_ref().unwrap().usdc_stopped);
        assert_eq!(withdraw(&mut l, 4), ActionResult::Rejected(0x28));
        decide(&mut l, 5, UpperBb::UpperL(false));
        assert_eq!(withdraw(&mut l, 8), APPLIED);
    }
}
