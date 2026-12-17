//! #115 caller outcomes through the branch to name validation at 0x366a889.
use vaults::sub_account::{ExistingSubAccount, SubAccountTracker};
use vaults::Address;

fn address(hex: &str) -> Address {
    assert_eq!(hex.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn creation_checks_global_child_before_label() {
    let derivations: Vec<_> = include_str!("sub_account_derive_address_115.tsv")
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .collect();
    let mut checked = 0;
    for line in include_str!("creation_admission_115.tsv").lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let row = &derivations[fields[0].parse::<usize>().unwrap()];
        let mut tracker = SubAccountTracker::new();
        if fields[2] != "-" {
            tracker.insert(address(fields[2]), [0xab; 20]);
        }
        let existing: Vec<_> = (0..row[2].parse::<u8>().unwrap())
            .map(|i| ExistingSubAccount {
                address: [i; 20],
                label: format!("old{i}"),
            })
            .collect();
        let timestamp = (
            row[3].parse().unwrap(),
            row[4].parse().unwrap(),
            row[5].parse().unwrap(),
            row[6].parse().unwrap(),
        );
        let admit = |label| {
            tracker.admit_new_sub_account(
                fields[1].parse().unwrap(),
                address(row[0]),
                &existing,
                timestamp,
                label,
            )
        };
        if fields[3] == "label" {
            assert_eq!(admit("fresh").unwrap().address, address(row[8]), "{line}");
            assert_eq!(admit("").unwrap_err().tag(), 0xe8, "{line}");
        } else {
            let tag = u16::from_str_radix(&fields[3][2..], 16).unwrap();
            for label in ["fresh", ""] {
                assert_eq!(admit(label).unwrap_err().tag(), tag, "{line}");
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 440);
}
