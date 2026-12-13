//! Compare the complete jump-table order with the independent #115 extraction.
use super::{is_special_address, keys, AdmissionKey, TradingState, MISSING_USER};
use std::collections::BTreeSet;

#[test]
fn all_entries_and_single_bit_neighbors() {
    let entries: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../../research/work-items/RE-021-scaled-precompile-route-115/iterator-cases.json"
    ))
    .unwrap();
    assert_eq!(entries.len(), 30);
    let mut addresses = BTreeSet::new();
    for (i, entry) in entries.iter().enumerate() {
        let hex = entry["key_hex"].as_str().unwrap();
        let address =
            std::array::from_fn(|j| u8::from_str_radix(&hex[2 * j..2 * j + 2], 16).unwrap());
        assert_eq!(entry["index"], i);
        assert_eq!(keys::address(keys::Known::at(i)).0, address);
        assert!(is_special_address(&address));
        assert!(addresses.insert(address));
    }

    // Flipping 0x20 in the first byte of a low address enters P20.
    // The other one-bit prefix, P40, ends before the smallest such low address.
    for address in &addresses {
        for bit in 0..160 {
            let mut other = *address;
            other[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                is_special_address(&other),
                addresses.contains(&other) || (bit == 5 && address[0] == 0),
                "{other:x?}"
            );
        }
    }
}

#[test]
fn exemption_uses_the_whole_address_and_precedes_user_lookup() {
    let mut state = TradingState::default();
    let mut check = |address| state.check(address, [AdmissionKey::Explicit(false)].into(), false);
    assert!(!is_special_address(&[0; 20]));
    assert_eq!(check([0; 20]), Ok(()));
    for (prefix, first, end) in [
        (0x20, 0u64, 99_999u64),
        (0x30, 0, 1_000_000),
        (0x31, 0, 1_000_000),
        (0x32, 0, 99_999),
        (0x40, 1, 2_000),
        (0x50, 0, 99_999),
    ] {
        for (suffix, allowed) in [
            (first.wrapping_sub(1), false),
            (first, true),
            (end - 1, true),
            (end, false),
            (end + 1, false),
        ] {
            let mut address = [0; 20];
            address[0] = prefix;
            address[12..].copy_from_slice(&suffix.to_be_bytes());
            assert_eq!(
                check(address),
                if allowed { Ok(()) } else { Err(MISSING_USER) }
            );
            for byte in 1..12 {
                address[byte] = 1;
                assert_eq!(check(address), Err(MISSING_USER));
                address[byte] = 0;
            }
        }
    }
}
