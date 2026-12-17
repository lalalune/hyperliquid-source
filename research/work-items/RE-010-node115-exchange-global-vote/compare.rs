//! Offline VoteGlobal comparison. Input supplies only the scenario, never the trace.
#![forbid(unsafe_code)]
use exchange::{
    action_wire::user::nested::{global::GlobalVote, outcome::OutcomeOperation},
    orchestrator::Exchange,
    Address,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};

fn address(s: &str) -> Address {
    assert_eq!(s.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("census") {
        return census();
    }
    let mut ex = Exchange::new();
    let mut candidates = BTreeMap::new();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace();
        if input.next().unwrap() == "1" {
            ex = Exchange::new();
            candidates.clear();
        }
        let chain = input.next().unwrap().parse().unwrap();
        let caller = address(input.next().unwrap());
        let tag: u64 = input.next().unwrap().parse().unwrap();
        let aux: u64 = input.next().unwrap().parse().unwrap();
        let response: u16 = input.next().unwrap().parse().unwrap();
        let mut entries = vec![];
        while let Some(who) = input.next() {
            entries.push(ValidatorEntry {
                signer: address(who),
                key: [entries.len() as u8 + 1; 32],
                hot_address: [0; 20],
                stake: input.next().unwrap().parse().unwrap(),
            });
        }
        let mut snapshots = SnapshotStore::new(11);
        if !entries.is_empty() {
            snapshots.insert_snapshot(EpochSnapshot { epoch: 11, entries });
        }
        let action = match tag {
            29 => GlobalVote::k(aux != 0),
            30 => GlobalVote::l(vec![]),
            31 => GlobalVote::m(aux),
            51 => GlobalVote::G(aux),
            93 => GlobalVote::zz(aux != 0),
            104 => GlobalVote::LL(OutcomeOperation::SetSubDeployers(vec![])),
            _ => panic!("unhandled word"),
        };
        assert_eq!(action.selector().index() as u64 + 20, tag);
        let mut calls = String::from("0");
        let result = ex.vote_global(chain, &snapshots, caller, &action, |state, chosen| {
            assert_eq!(*chosen, action);
            calls = format!("1 {tag} {aux} {}", (!state.global_votes.is_empty()) as u8);
            if response == 0x1a2 {
                Ok(())
            } else {
                Err(response)
            }
        });
        let (status, selected) = match result {
            Ok(sel) => (0x1a2, sel as u8),
            Err(e) => (e.status().unwrap(), 0),
        };
        candidates.insert((tag, aux), action);
        let pending: Vec<_> = candidates
            .iter()
            .filter_map(|(key, action)| ex.global_votes.pending(action).unwrap().map(|v| (key, v)))
            .collect();
        assert_eq!(pending.is_empty(), ex.global_votes.is_empty());
        print!("{status} {selected} {calls} {}", pending.len());
        for ((tag, aux), v) in pending {
            print!(" {tag} {aux} {}", v.validators.len());
            for key in &v.validators {
                print!(" {}", hex(key));
            }
            print!(" {}", v.listed.len());
            for key in &v.listed {
                print!(" {}", hex(key));
            }
        }
        println!();
    }
}

fn census() {
    use exchange::global_vote::listed_addresses;
    for listed in [false, true] {
        for (prior, foreign, existing) in [
            (2200, 0, true),
            (2200, 0, false),
            (2199, 1, false),
            (2199, 0, false),
        ] {
            let mut snapshots = SnapshotStore::new(11);
            snapshots.insert_snapshot(EpochSnapshot {
                epoch: 11,
                entries: vec![
                    ValidatorEntry {
                        key: [1; 32],
                        signer: [1; 20],
                        hot_address: [0; 20],
                        stake: 1,
                    },
                    ValidatorEntry {
                        key: [127; 32],
                        signer: [127; 20],
                        hot_address: [0; 20],
                        stake: 0,
                    },
                ],
            });
            let mut ex = Exchange::new();
            let own = if listed {
                listed_addresses(3)[0]
            } else {
                [1; 20]
            };
            let other = if listed {
                listed_addresses(3)[1]
            } else {
                [127; 20]
            };
            let size = prior + foreign;
            for index in 0..size {
                let user = if index < foreign { other } else { own };
                let action = GlobalVote::m(index);
                assert_eq!(
                    ex.vote_global(3, &snapshots, user, &action, |_, _| panic!()),
                    Ok(false)
                );
                assert!(ex.global_votes.pending(&action).unwrap().is_some());
            }
            let action = GlobalVote::m(if existing { size - 1 } else { size });
            assert_eq!(
                ex.vote_global(3, &snapshots, own, &action, |_, _| panic!()),
                Ok(false)
            );
            let n = (0..=size)
                .filter(|&i| {
                    ex.global_votes
                        .pending(&GlobalVote::m(i))
                        .unwrap()
                        .is_some()
                })
                .count();
            println!("{n}");
        }
    }
}
