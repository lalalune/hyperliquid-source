#[path = "../src/decoded.rs"]
mod decoded;
use decoded::apply_decoded;
use node115_link_staking_logical_state::{Key, LinkError, Relation, RelationKind};
use std::collections::{BTreeMap, BTreeSet};

fn snapshot(user: Key, chain: u8, flag: u8) -> [u8; 64] {
    let mut bytes = [0xa5; 64];
    bytes[40..60].copy_from_slice(&user);
    bytes[60] = chain;
    bytes[61] = flag;
    bytes
}

#[test]
fn decoder_error_cannot_consume_pending_even_with_matching_residual_key() {
    let trading = std::array::from_fn(|i| i as u8);
    let mut staking = trading;
    staking[19] = 255;
    let mut rows = BTreeMap::new();
    let stake = BTreeSet::from([staking]);
    let empty = BTreeSet::new();
    let request = snapshot(staking, 1, 0);
    let rejected = apply_decoded(&request, trading, &empty, &mut rows).unwrap();
    assert_eq!(rejected.result, Err(LinkError::MissingStakeKey));
    assert!(rows.is_empty());
    let pending = apply_decoded(&request, trading, &stake, &mut rows).unwrap();
    assert_eq!(pending.result, Ok(()));
    assert_eq!(
        rows[&trading],
        Relation {
            kind: RelationKind::Pending,
            peer: staking
        }
    );

    let before = rows.clone();
    let mut decoded = snapshot(trading, 0, 2);
    assert_eq!(apply_decoded(&decoded, staking, &empty, &mut rows), None);
    assert_eq!(rows, before);
    decoded[61] = 1;
    let finished = apply_decoded(&decoded, staking, &empty, &mut rows).unwrap();
    assert_eq!(finished.result, Ok(()));
    assert_eq!(
        finished.writes.iter().map(|w| w.key).collect::<Vec<_>>(),
        [trading, staking]
    );
    assert_eq!(
        rows[&trading],
        Relation {
            kind: RelationKind::TradingLinked,
            peer: staking
        }
    );
    assert_eq!(
        rows[&staking],
        Relation {
            kind: RelationKind::StakingLinked,
            peer: trading
        }
    );
}

#[test]
fn all_twenty_user_bytes_affect_membership() {
    let user = [0x33; 20];
    let stake = BTreeSet::from([user]);
    let mut rows = BTreeMap::new();
    for byte in 40..60 {
        let mut decoded = snapshot(user, 1, 0);
        decoded[byte] ^= 1;
        let outcome = apply_decoded(&decoded, [0; 20], &stake, &mut rows).unwrap();
        assert_eq!(outcome.result, Err(LinkError::MissingStakeKey));
        assert!(rows.is_empty());
    }
}
