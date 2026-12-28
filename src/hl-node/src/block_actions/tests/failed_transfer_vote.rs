// SPDX-License-Identifier: MIT
//! RE-010 #3912. MessagePack EE votes from discovery through the block and ledger.
use super::*;
use evm::system_transactions::{Erc20Transfer, TransferData};
use evm::u256::U256;

const CASES: &str = include_str!("../../../../../research/work-items/RE-010-i3912-ee-transfer-queue-115/cases.txt");
const CHAIN: ChainName = ChainName::Testnet;

fn transfer(digit: u8) -> Erc20Transfer {
    let i = digit - b'0';
    let token = u64::from(i);
    Erc20Transfer {
        wei: U256([token, token + 1, token + 2, token + 3]),
        token,
        system_address: [i + 1; 20],
        contract: [i + 2; 20],
        user: [i + 3; 20],
        data: (i % 2 == 1).then(|| TransferData {
            recipient: [i + 10; 32],
            gas_limit: token + 50,
            nonce: token + 60,
            chain: u32::from(i) + 70,
            data: b"abc".to_vec(),
        }),
    }
}

fn rows(ids: &str) -> impl Iterator<Item = Erc20Transfer> + '_ {
    ids.bytes().filter(u8::is_ascii_digit).map(transfer)
}

fn setup(ids: &str) -> Ledgers {
    let mut l = with_owner();
    l.l1_validators = three_validators();
    let listed = exchange::global_vote::listed_addresses(CHAIN as u8)[0];
    for user in [listed, [1; 20], [2; 20]] {
        l.spot.user_states.entry(user).or_default();
    }
    l.l1_to_evm = Some(L1ToEvm {
        erc20: vec![transfer(b'9')],
        failed: rows(ids).collect(),
        ..Default::default()
    });
    l
}

fn vote(l: &mut Ledgers, time: u64, decision: u8, voters: &[Address]) {
    let mut bytes = b"\x82\xa4type\xb0VoteGlobalAction\xa2EE".to_vec();
    assert!(Choice::decode(&bytes).is_none());
    bytes.push(0xc2 + decision - b'0');
    let body = NamedAction::parse(&bytes).unwrap();
    let actions = voters
        .iter()
        .map(|&who| {
            let step = plan_step(&bytes, &body, CHAIN, l).unwrap();
            (who, time, step)
        })
        .collect();
    assert_eq!(at(l, time, actions), vec![APPLIED; voters.len()]);
}

#[test]
fn failed_transfer_votes_match_the_three_executors() {
    let listed = exchange::global_vote::listed_addresses(CHAIN as u8)[0];
    let mut l = setup("-");
    let mut steps = 0;
    for line in CASES.lines().skip(1) {
        let f: Vec<_> = line.split_whitespace().collect();
        let index: usize = f[3].parse().unwrap();
        if index == 0 {
            l = setup(f[1]);
        }
        let decision = f[2].as_bytes()[index];
        let time = START + (2 * index as u64 + 1) * 1_000;
        let old = l.l1_to_evm.clone();
        vote(&mut l, time, decision, &[[1; 20], [2; 20]]);
        assert_eq!(l.l1_to_evm, old, "stake alone {line}");
        l = Ledgers::decode(CHAIN, &l.encode()).unwrap();
        assert_eq!(l.l1_to_evm, old, "restore {line}");
        vote(&mut l, time + 1_000, decision, &[listed]);
        let queues = l.l1_to_evm.as_ref().unwrap();
        let expected = rows(f[4])
            .map(|mut row| {
                if row.token != 9 {
                    row.data = None;
                }
                row
            })
            .collect::<Vec<_>>();
        assert_eq!(queues.erc20, expected, "{line}");
        assert!(queues.failed.iter().cloned().eq(rows(f[5])), "{line}");
        steps += 1;
    }
    assert_eq!(steps, 29);
}

#[test]
fn failed_transfer_tail_is_optional_and_rejects_corruption() {
    let mut l = setup("12");
    let raw = l.encode();
    let tail = l.l1_to_evm.as_ref().unwrap().encode_failed();
    l.l1_to_evm.as_mut().unwrap().failed.clear();
    let old = l.encode();
    assert!(raw.ends_with(&tail));
    assert_eq!(Ledgers::decode(CHAIN, &old).unwrap().l1_to_evm, l.l1_to_evm);
    assert!(Ledgers::decode(CHAIN, &raw[..raw.len() - 1]).is_err());
    let mut trailing = raw;
    trailing.push(0);
    assert!(Ledgers::decode(CHAIN, &trailing).is_err());
}
