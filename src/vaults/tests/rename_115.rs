//! Replay RE-001-i3925-subaccount-rename-ownership, node #115 at 0x366b0d0.
use vaults::sub_account::{check_sub_account_membership, modify_sub_account, ExistingSubAccount};

fn row(hex: &str, name: &str) -> ExistingSubAccount {
    assert_eq!(hex.len(), 40);
    ExistingSubAccount {
        address: std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()),
        label: name.to_owned(),
    }
}

#[test]
fn action_31_moves_the_label_only_on_success() {
    let owner = std::array::from_fn(|i| i as u8);
    let account = std::array::from_fn(|i| 40 + i as u8);
    let vectors = include_str!("rename_115.tsv");
    assert_eq!(vectors.lines().count(), 74);
    for line in vectors.lines() {
        let [case, children, label, tag, changed]: [&str; 5] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let wanted = u16::from_str_radix(tag, 16).unwrap();
        let changed: isize = changed.parse().unwrap();
        let mut rows = if matches!(children, "" | "-") {
            vec![]
        } else {
            children
                .split(',')
                .zip(["Alpha", "bETA", "six"])
                .map(|(hex, name)| row(hex, name))
                .collect::<Vec<_>>()
        };
        let before = rows.clone();
        let buffers: Vec<_> = rows.iter().map(|r| r.label.as_ptr()).collect();
        let mut input = String::with_capacity(if label.is_empty() {
            0
        } else {
            label.len() + 11
        });
        input.push_str(label);
        let incoming = (input.as_ptr(), input.capacity());
        let actual = if label == "-" {
            let selected = (children != "-").then_some(rows.as_slice());
            check_sub_account_membership(owner, selected, account)
                .unwrap_or_else(|prefix| u16::from_le_bytes([prefix[0], prefix[1]]))
        } else {
            modify_sub_account(&mut rows, account, input).unwrap_or_else(|e| e.tag())
        };
        assert_eq!(actual, wanted, "{case}");
        for (i, r) in rows.iter().enumerate() {
            if i as isize == changed {
                assert_eq!(r.address, before[i].address, "{case}");
                assert_eq!(r.label, label, "{case}");
                assert_eq!((r.label.as_ptr(), r.label.capacity()), incoming, "{case}");
            } else {
                assert_eq!(r, &before[i], "{case}");
                assert_eq!(r.label.as_ptr(), buffers[i], "{case}");
            }
        }
    }
}
