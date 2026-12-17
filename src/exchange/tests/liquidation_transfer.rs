//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-liquidation-transfer/verify.py.

use std::collections::BTreeMap;

use exchange::bole_position::{Leg, Position, UserPositions};
use exchange::liquidation_transfer::*;
use exchange::set_bole::SYSTEM_USER;

/// `key:value` entries.
fn entries(text: &str) -> impl Iterator<Item = (u64, &str)> {
    let rows = text.split(' ').filter(|row| *row != "-");
    rows.map(|row| {
        let (key, value) = row.split_once(':').unwrap();
        (key.parse().unwrap(), value)
    })
}

fn legs(text: &str) -> Vec<Leg> {
    let words: Vec<u64> = text.split('/').map(|word| word.parse().unwrap()).collect();
    let leg = |pair: &[u64]| Leg {
        carried: pair[0],
        shares: pair[1],
    };
    words.chunks_exact(2).map(leg).collect()
}

fn positions(text: &str) -> Option<UserPositions> {
    let mut held = UserPositions::new();
    if text == "none" {
        return None;
    }
    for (token, row) in entries(text) {
        let [borrow, supply] = legs(row)[..] else {
            panic!("{row}")
        };
        held.insert(token, Position { borrow, supply });
    }
    Some(held)
}

/// What is taken, then what is kept, if anything.
fn split(text: &str) -> Option<SplitLeg> {
    let legs = (text != "-").then(|| legs(text))?;
    Some(SplitLeg {
        taken: legs[0],
        kept: legs.get(1).copied(),
    })
}

#[test]
fn transfers_match_the_target() {
    let mut count = 0;
    for line in include_str!("data/liquidation_transfer.tsv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        let mut user = [0; 20];
        match f[0] {
            "77" => user[19] = 0x77,
            other => {
                assert_eq!(other, "bb".repeat(20));
                user = SYSTEM_USER;
            }
        }
        let other = ([0xcc; 20], positions("1:5/6/7/8").unwrap());
        let mut users = BTreeMap::from([other.clone()]);
        for (key, held) in [(user, f[1]), (SYSTEM_USER, f[2])] {
            if let Some(held) = positions(held) {
                users.insert(key, held);
            }
        }
        let plan = entries(f[3]).map(|(token, sides)| {
            let (borrow, supply) = sides.split_once(',').unwrap();
            let position = SplitPosition {
                borrow: split(borrow),
                supply: split(supply),
            };
            (token, position)
        });
        transfer_positions(&mut users, &user, &plan.collect());
        let want = BTreeMap::from([
            other,
            (SYSTEM_USER, positions(f[5]).unwrap()),
            (user, positions(f[4]).unwrap()),
        ]);
        assert_eq!(users, want, "{line}");
        count += 1;
    }
    assert_eq!(count, 229);
}
