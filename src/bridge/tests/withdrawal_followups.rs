use bridge::raw_signature_tracker::{RawSignatureTracker, ValidatorKey, VoteAuthority, VoteStep};
use bridge::state::{
    FinishedWithdrawals, WithdrawalFinishStop::*, WithdrawalHandoff, WithdrawalRemoval,
    WithdrawalRows, WithdrawalSelectionStop::*, WithdrawalSide::*,
};
use bridge::BridgeRequestKey;
use std::collections::{BTreeMap, BTreeSet};

struct SingleMember;
impl VoteAuthority for SingleMember {
    fn active_member(&self, voter: &ValidatorKey) -> Option<bool> {
        Some(*voter == [7; 32])
    }
    fn has_quorum(&self, voters: &BTreeSet<ValidatorKey>) -> bool {
        voters.contains(&[7; 32])
    }
}

fn put(buf: &mut [u8], offset: usize, word: u64) {
    buf[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
}

#[test]
fn ordered_effects_of_one_decision() {
    for case in [
        "absent",
        "first_stop",
        "second_stop",
        "grow",
        "promote",
        "replace",
        "insert",
        "miss80",
        "missb8",
        "both_miss",
    ] {
        let key = BridgeRequestKey {
            address: [0xa4; 20],
            word: u64::MAX - 1,
        };
        let other = BridgeRequestKey {
            word: u64::MAX,
            ..key.clone()
        };
        let prefix = std::array::from_fn(|i| (i * 7) as u8);
        let mut tagged_lookup = [7; 33];
        tagged_lookup[0] = 1;
        let handoff = WithdrawalHandoff {
            key: key.clone(),
            prefix,
            tagged_lookup,
        };
        // Project the vote into the consumed helper lanes. The physical
        // fixtures below are separate post-helper snapshots.
        let mut tracker = RawSignatureTracker::default();
        let voter = if case == "absent" {
            None
        } else {
            Some([7; 32])
        };
        let step = tracker.vote(&key, prefix, voter, &SingleMember);
        assert_eq!(matches!(step, VoteStep::Decided { .. }), case != "absent");

        let mut a = [0; 72];
        put(&mut a, 8, 42);
        a[16..36].fill(8);
        put(&mut a, 40, 2);
        put(&mut a, 48, 101);
        put(&mut a, 56, 1);
        put(&mut a, 64, 1);
        let mut flat = [[0; 96]; 2];
        flat[1][..32].copy_from_slice(&a[8..40]);
        put(&mut flat[1], 32, 3);
        put(&mut flat[1], 40, 100);
        if case == "first_stop" {
            put(&mut flat[1], 88, 1);
        }
        let mut b = [0; 72];
        b[33..65].copy_from_slice(&prefix);
        put(&mut b, 0, 1 << 63);
        put(&mut b, 8, 201);
        put(&mut b, 24, 1);
        let mut leaf = vec![0; 0x430];
        leaf[0x42a] = 1;
        leaf[0x2c0..0x2e0].copy_from_slice(&prefix);
        put(&mut leaf, 0, 4);
        put(&mut leaf, 8, 200);
        if case == "second_stop" {
            put(&mut leaf, 32, 1 << 63);
            put(&mut leaf, 40, 202);
            put(&mut leaf, 56, 1);
        }
        let images = BTreeMap::from([(201, leaf)]);
        let rows = |side, row, miss: bool| {
            let mut data = vec![(other.clone(), [0; 72])];
            if !miss {
                data.insert(0, (key.clone(), row));
            }
            WithdrawalRows::from_sorted(side, 2, 1, data).unwrap()
        };
        let mut requests = rows(At80, a, matches!(case, "miss80" | "both_miss"));
        let mut votes = rows(AtB8, b, matches!(case, "missb8" | "both_miss"));
        let mut finished = FinishedWithdrawals::with_capacity(usize::from(case != "grow"));
        if case == "promote" {
            for i in 0..64 {
                let row = BridgeRequestKey {
                    word: i,
                    address: [0xb0; 20],
                };
                finished.put(&row, [i as u8 + 1; 12], &mut [0; 12]).unwrap();
            }
        }
        if case == "replace" {
            finished.put(&key, [0xee; 12], &mut [0; 12]).unwrap();
        }
        let value = std::array::from_fn(|i| 0x71 + i as u8);
        let mut output = [0xcc; 112];
        let mut trace = vec![];
        let result = handoff.finish_rows(
            &step.result_image(),
            [
                WithdrawalRemoval {
                    rows: &mut requests,
                    flat: Some(&flat),
                    images: &images,
                },
                WithdrawalRemoval {
                    rows: &mut votes,
                    flat: None,
                    images: &images,
                },
            ],
            &mut finished,
            value,
            |p, n| trace.push((p, n)),
            &mut output,
        );
        let remaining = |rows: &WithdrawalRows| {
            assert_eq!(rows.entries().last().unwrap().0, other);
            rows.entries().count()
        };
        let counts = (
            remaining(&requests),
            remaining(&votes),
            finished.entries().count(),
        );
        println!(
            "{} {case} {result:?} {counts:?} {trace:?} {:?}",
            if case == "promote" {
                "conversion"
            } else {
                "follow"
            },
            &output[..35]
        );
        let expected = match case {
            "first_stop" => Err(Removal(At80, Nonempty)),
            "second_stop" => Err(Removal(AtB8, NoVoter)),
            _ => Ok(()),
        };
        assert_eq!(result, expected);
        assert_eq!(finished.is_tree(), case == "promote");
        if case == "grow" {
            assert_eq!((finished.capacity(), finished.head()), (4, 3));
        }
        let mut wanted = [0xcc; 112];
        if result.is_ok() {
            wanted[..3].copy_from_slice(&[0xa2, 1, u8::from(case != "absent")]);
            if case != "absent" {
                wanted[3..35].copy_from_slice(&prefix);
                assert_eq!(finished.entries().next(), Some(&(key.clone(), value)));
            }
        }
        assert_eq!(output, wanted);
        assert_eq!(
            counts,
            match case {
                "absent" => (2, 2, 0),
                "first_stop" => (1, 2, 0),
                "second_stop" => (1, 1, 0),
                "promote" => (1, 1, 65),
                _ => (1, 1, 1),
            }
        );
        let first = [(100, 312), (101, 192)];
        let second = [(200, 128), (201, 1072)];
        let expected_trace = match case {
            "absent" | "first_stop" | "both_miss" => vec![],
            "second_stop" | "missb8" => first.to_vec(),
            "miss80" => second.to_vec(),
            _ => [first, second].concat(),
        };
        assert_eq!(trace, expected_trace);
    }
}
