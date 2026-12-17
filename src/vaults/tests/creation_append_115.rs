//! Replay the normal return paths of #115 at 0x366a620 through the Vec append.
use vaults::sub_account::{ExistingSubAccount, SubAccountTracker, TAG_SUCCESS};
use vaults::Address;

fn address(hex: &str) -> Address {
    assert_eq!(hex.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn creation_returns_the_input_and_appends_an_independent_copy() {
    let inputs: Vec<_> = include_str!("sub_account_derive_address_115.tsv")
        .lines()
        .skip(1)
        .map(|row| row.split('\t').collect::<Vec<_>>())
        .collect();
    let cases = include_str!("creation_append_115.tsv");
    let mut successes = 0;
    for line in cases.lines() {
        let [idx, full, volume, collisions, label, tag]: [&str; 6] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let data = &inputs[idx.parse::<usize>().unwrap()];
        let master = address(data[0]);
        let child = address(data[8]);
        let count = data[2].parse::<usize>().unwrap();
        let timestamp = (
            data[3].parse().unwrap(),
            data[4].parse().unwrap(),
            data[5].parse().unwrap(),
            data[6].parse().unwrap(),
        );
        let mut rows = Vec::with_capacity(count + usize::from(full == "0"));
        rows.extend((0..count).map(|i| ExistingSubAccount {
            address: [i as u8; 20],
            label: format!("old{i}"),
        }));
        let prior_rows = rows.clone();
        let mut tracker = SubAccountTracker::new();
        if collisions == "2" {
            tracker.insert([0; 20], [0; 20]);
        }
        if collisions != "0" {
            tracker.insert(child, [171; 20]);
        }
        let prior_tracker = tracker.clone();
        let mut input = String::new();
        if !label.is_empty() {
            input.reserve_exact(label.len() + 17);
            input.push_str(label);
        }
        let original = (input.as_ptr(), input.capacity());
        let result = tracker.create_sub_account(
            volume.parse().unwrap(),
            master,
            &mut rows,
            timestamp,
            input,
        );
        let expected = u16::from_str_radix(tag, 16).unwrap();
        assert_eq!(&rows[..count], prior_rows, "{line}");
        if expected == TAG_SUCCESS {
            successes += 1;
            let created = result.unwrap();
            assert_eq!(created.address, child, "{line}");
            assert_eq!(created.label, label, "{line}");
            assert_eq!(
                (created.label.as_ptr(), created.label.capacity()),
                original,
                "{line}"
            );
            assert_eq!(rows.len(), count + 1);
            assert_eq!(rows[count], created);
            assert_ne!(rows[count].label.as_ptr(), original.0);
            assert_eq!(rows[count].label.capacity(), label.len());
            assert_eq!(tracker.master_lookup(&child), Some(master));
            assert_eq!(tracker.len(), prior_tracker.len() + 1);
        } else {
            assert_eq!(result.unwrap_err().tag(), expected, "{line}");
            assert_eq!(rows, prior_rows);
            assert_eq!(tracker, prior_tracker);
        }
    }
    assert_eq!((cases.lines().count(), successes), (160, 43));
}
