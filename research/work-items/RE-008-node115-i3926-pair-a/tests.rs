// SPDX-License-Identifier: MIT
use base::Address;
use std::collections::BTreeSet;
use vote_quorum_probe::{share_has_quorum, Share};

fn key(n: u16) -> Address {
    let mut bytes = [0x83; 20];
    bytes[18..].copy_from_slice(&n.to_be_bytes());
    Address(bytes)
}

#[test]
fn ordered_and_empty() {
    let empty = BTreeSet::new();
    let one = [key(1)].into();
    for q in [0.0, -0.0] {
        assert!(share_has_quorum(&Share(q), &&empty, &empty));
    }
    for q in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        assert!(!share_has_quorum(&Share(q), &&empty, &one));
    }
    assert!(share_has_quorum(&Share(f64::NEG_INFINITY), &&one, &empty));
    assert!(!share_has_quorum(&Share(f64::NAN), &&one, &one));
}

#[test]
fn strict_fraction_across_tree_levels() {
    let all = (0..512).map(|i| key(i * 2)).collect();
    // Among the first n integers exactly ceil(n/2) are in the even set.
    for n in 0u16..=1024 {
        let voters = (0..n).map(key).collect();
        let tie = f64::from(n.div_ceil(2)) / 512.0;
        let check = |q| share_has_quorum(&Share(q), &&all, &voters);
        assert_eq!(check(tie), n == 0);
        assert!(check(tie.next_down()));
        assert!(!check(tie.next_up()));
    }
}
