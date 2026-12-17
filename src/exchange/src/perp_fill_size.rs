//! Perpetual fill participants at #115 VA 0x22f6d50.
//! See RE-010-node115-exchange-perp-match-entry/fill-users.
use crate::{trading::OrderError, Address};
use node115_assets::{OverflowSink, Sz, Szi};
use std::collections::BTreeSet;

/// Return both users in bid, ask order and accumulate owners whose position
/// closed or reversed. Only tag 1 supplies a pre-fill position. With neither
/// tag present the target returns the users without inspecting the size.
pub fn record_fill_users(
    sides: [(Address, Option<Szi>); 2],
    lots: Sz,
    closed_or_flipped: &mut BTreeSet<Address>,
    sink: &mut impl OverflowSink,
) -> Result<[Address; 2], OrderError> {
    for (index, (user, position)) in sides.iter().enumerate() {
        if let Some(before) = position {
            let size = lots.to_signed().ok_or(OrderError::InvalidLayout)?;
            let delta = if index == 0 { size } else { Szi(-size.0) };
            if before.sign_changed_from_nonzero(before.sat_add(delta, sink)) {
                closed_or_flipped.insert(*user);
            }
        }
    }
    Ok(sides.map(|(user, _)| user))
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_assets::{OverflowKind, RecordingOverflowSink};

    const BID: Address = [2; 20];
    const ASK: Address = [1; 20];

    #[test]
    fn returns_both_users_but_only_accumulates_closes_and_reversals() {
        let mut sink = RecordingOverflowSink::default();
        let mut owners = BTreeSet::new();
        for (bid, ask, expected) in [
            (0, 0, vec![]),
            (-6, 6, vec![]),
            (-5, 6, vec![BID]),
            (-6, 4, vec![ASK]),
            (-4, 5, vec![ASK, BID]),
        ] {
            owners.clear();
            let sides = [(BID, Some(Szi(bid))), (ASK, Some(Szi(ask)))];
            let users = record_fill_users(sides, Sz(5), &mut owners, &mut sink).unwrap();
            assert_eq!(users, [BID, ASK]);
            assert_eq!(owners, BTreeSet::from_iter(expected));
        }
        assert!(sink.events.is_empty());
    }

    #[test]
    fn each_present_side_checks_size_before_applying_it() {
        let mut sink = RecordingOverflowSink::default();
        let mut owners = BTreeSet::from([ASK]);
        let invalid = Sz(1 << 63);
        for sides in [
            [(BID, Some(Szi(-1))), (ASK, None)],
            [(BID, None), (ASK, Some(Szi(1)))],
        ] {
            assert_eq!(
                record_fill_users(sides, invalid, &mut owners, &mut sink),
                Err(OrderError::InvalidLayout)
            );
        }
        let absent = [(BID, None), (ASK, None)];
        assert_eq!(
            record_fill_users(absent, invalid, &mut owners, &mut sink),
            Ok([BID, ASK])
        );
        assert_eq!(owners, BTreeSet::from([ASK]));
        assert!(sink.events.is_empty());
    }

    #[test]
    fn skipping_the_bid_preserves_ask_direction_and_prior_membership() {
        let mut owners = BTreeSet::from([BID]);
        let sides = [(BID, None), (ASK, Some(Szi(1)))];
        for _ in 0..2 {
            record_fill_users(
                sides,
                Sz(1),
                &mut owners,
                &mut RecordingOverflowSink::default(),
            )
            .unwrap();
            assert_eq!(owners, BTreeSet::from([BID, ASK]));
        }
    }

    #[test]
    fn saturation_reports_twice_without_spurious_reversal() {
        let mut sink = RecordingOverflowSink::default();
        let mut owners = BTreeSet::new();
        let sides = [(BID, Some(Szi(i64::MAX))), (ASK, Some(Szi(i64::MIN)))];
        record_fill_users(sides, Sz(i64::MAX as u64), &mut owners, &mut sink).unwrap();
        assert_eq!(sink.events, [OverflowKind::SignedAdd; 2]);
        assert!(owners.is_empty());
    }
}
