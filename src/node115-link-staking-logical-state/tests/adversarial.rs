// SPDX-License-Identifier: MIT
//! Target-grounded boundary, error-precedence and role-swap tests for
//! `node115-link-staking-logical-state`
//! (Node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_link_staking_logical_state::{
    apply, Key, LinkError, Mode, Relation, RelationKind, Write,
};
use std::collections::{BTreeMap, BTreeSet};

fn key(b: u8) -> Key {
    let mut k = [0u8; 20];
    k[0] = b;
    k
}

#[test]
fn request_error_precedence_and_codes_and_tags() {
    let k1 = key(1);
    let k2 = key(2);
    let k3 = key(3);
    let mut rels = BTreeMap::new();
    rels.insert(
        k1,
        Relation {
            kind: RelationKind::TradingLinked,
            peer: k3,
        },
    );

    // 1. MissingStakeKey wins over SameKeys and TradingAlreadyLinked.
    let empty_stakes = BTreeSet::new();
    let o1 = apply(Mode::Request, k1, k1, &empty_stakes, &mut rels);
    assert_eq!(o1.result, Err(LinkError::MissingStakeKey));
    assert_eq!(o1.code(), 1);
    assert_eq!(o1.observed_tags(), (0x0f, 0x16f));
    assert!(o1.writes.is_empty());
    assert_eq!(
        LinkError::MissingStakeKey.message(),
        "Staking user has no staked HYPE"
    );

    // 2. SameKeys wins over TradingAlreadyLinked once staking key is in stake_keys.
    let stakes = BTreeSet::from([k1, k2]);
    let o2 = apply(Mode::Request, k1, k1, &stakes, &mut rels);
    assert_eq!(o2.result, Err(LinkError::SameKeys));
    assert_eq!(o2.code(), 2);

    // 3. TradingAlreadyLinked wins over StakingAlreadyLinked.
    rels.insert(
        k2,
        Relation {
            kind: RelationKind::StakingLinked,
            peer: k3,
        },
    );
    let o3 = apply(Mode::Request, k1, k2, &stakes, &mut rels);
    assert_eq!(o3.result, Err(LinkError::TradingAlreadyLinked));
    assert_eq!(o3.code(), 3);

    // 4. StakingAlreadyLinked fires when trading is unlinked and staking is linked.
    let k4 = key(4);
    let o4 = apply(Mode::Request, k4, k2, &stakes, &mut rels);
    assert_eq!(o4.result, Err(LinkError::StakingAlreadyLinked));
    assert_eq!(o4.code(), 4);
}

#[test]
fn request_then_finalize_role_swap_ignores_stake_keys_on_finalize_and_overwrites_pending() {
    let trading = key(10);
    let stake_a = key(20);
    let stake_b = key(21);
    let stakes = BTreeSet::from([stake_a, stake_b]);
    let mut rels = BTreeMap::new();

    // First request from trading -> stake_a writes Pending.
    let r1 = apply(Mode::Request, trading, stake_a, &stakes, &mut rels);
    assert_eq!(r1.result, Ok(()));
    assert_eq!(r1.code(), 0);
    assert_eq!(r1.observed_tags(), (0x0e, 0x1a2));
    assert_eq!(
        r1.writes,
        vec![Write {
            key: trading,
            relation: Relation {
                kind: RelationKind::Pending,
                peer: stake_a,
            },
        }]
    );

    // Pending trading user is NOT considered linked and may re-request with stake_b.
    let r2 = apply(Mode::Request, trading, stake_b, &stakes, &mut rels);
    assert_eq!(r2.result, Ok(()));
    assert_eq!(rels[&trading].peer, stake_b);

    // Stale stake_a attempting Finalize gets MissingPendingRequest (code 5).
    let f_bad = apply(Mode::Finalize, stake_a, trading, &BTreeSet::new(), &mut rels);
    assert_eq!(f_bad.result, Err(LinkError::MissingPendingRequest));
    assert_eq!(f_bad.code(), 5);

    // Finalize from stake_b succeeds even with empty stake_keys and emits trading write before staking write.
    let f_ok = apply(Mode::Finalize, stake_b, trading, &BTreeSet::new(), &mut rels);
    assert_eq!(f_ok.result, Ok(()));
    assert_eq!(f_ok.observed_tags(), (0x0e, 0x1a2));
    assert_eq!(
        f_ok.writes,
        vec![
            Write {
                key: trading,
                relation: Relation {
                    kind: RelationKind::TradingLinked,
                    peer: stake_b,
                },
            },
            Write {
                key: stake_b,
                relation: Relation {
                    kind: RelationKind::StakingLinked,
                    peer: trading,
                },
            },
        ]
    );
    assert_eq!(rels[&trading].kind, RelationKind::TradingLinked);
    assert_eq!(rels[&stake_b].kind, RelationKind::StakingLinked);
}
