//! Node #115 chain address-set selectors `0x46f3fc0` / `0x46f40b0` and the gated static `0x64fdbb0`.
//!
//! Expectations come from `research/work-items/RE-015-node115-chain-set-selectors/records.json`,
//! which `verify.py` in that packet re-derives from the pinned binary (initializer key sequences,
//! file-backed statics and the complete direct-reference census).

use std::collections::BTreeSet;

use l1_shared::chain_ext::{
    chain_addresses, chain_wrapper_addresses, gated_tag3_addresses, is_chain_privileged_address,
    is_chain_wrapper_address, is_gated_tag3_address, ChainKind, GATED_TAG3_ADDRESSES,
    GATED_TAG3_EXTRA, INVALID_CHAIN_ERROR, MAINNET_ADDRESSES, MAINNET_WRAPPER_ADDRESSES,
    MAINNET_WRAPPER_EXTRA, SANDBOX_ADDRESSES, TESTNET_ADDRESSES,
};
use l1_shared::Address;

const RECORDS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-015-node115-chain-set-selectors/records.json"
));

/// Gate records that `verify.py` in `RE-015-node115-locus-chain-field-and-gate` re-derives from the
/// pinned binary: per poll body, the `cmp byte [rbx+0x72], imm` immediate and the branch that follows.
const GATE_RECORDS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-015-node115-locus-chain-field-and-gate/records.json"
));

fn hex(a: &Address) -> String {
    a.iter().map(|b| format!("{b:02x}")).collect()
}

/// Extracts the 40-hex-digit keys listed for one static under the packet's `"contents"` object.
fn packet_contents(records: &str, payload: &str) -> Vec<String> {
    let contents = records.find("\"contents\": {").expect("contents object");
    let tail = &records[contents..];
    let start = tail.find(&format!("\"{payload}\": [")).expect("payload row") + payload.len() + 5;
    let end = start + tail[start..].find(']').expect("row end");
    tail[start..end]
        .split('"')
        .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .collect()
}

fn as_hex(set: &[Address]) -> Vec<String> {
    set.iter().map(hex).collect()
}

#[test]
fn rust_sets_equal_the_binary_derived_packet_contents() {
    assert_eq!(as_hex(&MAINNET_ADDRESSES), packet_contents(RECORDS, "0x64fdb30"));
    assert_eq!(as_hex(&SANDBOX_ADDRESSES), packet_contents(RECORDS, "0x64fdb50"));
    assert_eq!(as_hex(&TESTNET_ADDRESSES), packet_contents(RECORDS, "0x64fdb70"));
    assert_eq!(as_hex(&MAINNET_WRAPPER_ADDRESSES), packet_contents(RECORDS, "0x64fdb90"));
    assert_eq!(as_hex(&GATED_TAG3_ADDRESSES), packet_contents(RECORDS, "0x64fdbb0"));
    // The packet records the wrapper key as .rodata 0x7db8d2 (16 bytes) plus imm32 0xfd982749.
    assert!(RECORDS.contains(&format!("\"key\": \"{}\"", hex(&MAINNET_WRAPPER_EXTRA))));
}

#[test]
fn packet_comparison_rejects_a_one_byte_change() {
    let mut wrong = MAINNET_WRAPPER_ADDRESSES;
    wrong[1][19] ^= 1;
    assert_ne!(as_hex(&wrong), packet_contents(RECORDS, "0x64fdb90"));
    let corrupted = RECORDS.replacen("66be52ec79f829cc88e5778a255e2cb9492798fd", "66be52ec79f829cc88e5778a255e2cb9492798fc", 1);
    assert_ne!(as_hex(&MAINNET_WRAPPER_ADDRESSES), packet_contents(&corrupted, "0x64fdb90"));
}

#[test]
fn wrapper_selector_0x46f40b0_differs_from_0x46f3fc0_only_for_mainnet() {
    assert_eq!(chain_wrapper_addresses(ChainKind::Local), Err(INVALID_CHAIN_ERROR));
    for chain in [ChainKind::Sandbox, ChainKind::Testnet] {
        let plain: &[Address] = chain_addresses(chain).unwrap();
        assert_eq!(chain_wrapper_addresses(chain).unwrap(), plain);
    }
    let wrapper = chain_wrapper_addresses(ChainKind::Mainnet).unwrap();
    let mut expected: BTreeSet<Address> = MAINNET_ADDRESSES.iter().copied().collect();
    assert!(expected.insert(MAINNET_WRAPPER_EXTRA), "extra key is new to the Mainnet set");
    assert_eq!(wrapper, expected.into_iter().collect::<Vec<_>>().as_slice());
    assert_eq!(is_chain_wrapper_address(ChainKind::Mainnet, &MAINNET_WRAPPER_EXTRA), Ok(true));
    assert_eq!(is_chain_privileged_address(ChainKind::Mainnet, &MAINNET_WRAPPER_EXTRA), Ok(false));
    for a in MAINNET_ADDRESSES {
        assert_eq!(is_chain_wrapper_address(ChainKind::Mainnet, &a), Ok(true));
    }
    assert_eq!(is_chain_wrapper_address(ChainKind::Testnet, &MAINNET_WRAPPER_EXTRA), Ok(false));
    assert_eq!(is_chain_wrapper_address(ChainKind::Local, &MAINNET_WRAPPER_EXTRA), Err(INVALID_CHAIN_ERROR));
}

#[test]
fn gated_static_0x64fdbb0_is_sorted_and_extends_the_mainnet_set() {
    for pair in GATED_TAG3_ADDRESSES.windows(2).chain(MAINNET_WRAPPER_ADDRESSES.windows(2)) {
        assert!(pair[0] < pair[1]);
    }
    let gated: BTreeSet<Address> = GATED_TAG3_ADDRESSES.iter().copied().collect();
    let mainnet: BTreeSet<Address> = MAINNET_ADDRESSES.iter().copied().collect();
    assert_eq!(gated.difference(&mainnet).copied().collect::<Vec<_>>(), vec![GATED_TAG3_EXTRA]);
    assert!(!gated.contains(&MAINNET_WRAPPER_EXTRA));
}

#[test]
fn gated_tag3_selector_fires_only_for_mainnet() {
    // The `+0x72` gate (`cmp byte [rbx+0x72], 3`) reaches static 0x64fdbb0 only for the Mainnet
    // discriminant; every other chain takes the ungated path and never reads this set.
    assert_eq!(gated_tag3_addresses(ChainKind::Mainnet), Some(&GATED_TAG3_ADDRESSES));
    for chain in [ChainKind::Local, ChainKind::Sandbox, ChainKind::Testnet] {
        assert_eq!(gated_tag3_addresses(chain), None);
        assert_eq!(is_gated_tag3_address(chain, &GATED_TAG3_EXTRA), None);
    }
    assert_eq!(is_gated_tag3_address(ChainKind::Mainnet, &GATED_TAG3_EXTRA), Some(true));
    for a in MAINNET_ADDRESSES {
        assert_eq!(is_gated_tag3_address(ChainKind::Mainnet, &a), Some(true));
    }
    // The gated set is distinct from the tag-3 wrapper set: the wrapper's extra key is not gated,
    // and the gated extra key is not in the wrapper set.
    assert_eq!(is_gated_tag3_address(ChainKind::Mainnet, &MAINNET_WRAPPER_EXTRA), Some(false));
    assert_eq!(is_chain_wrapper_address(ChainKind::Mainnet, &GATED_TAG3_EXTRA), Ok(false));
}

/// The value of `key` on its line inside one gate object of the packet records.
fn gate_field<'a>(chunk: &'a str, key: &str) -> &'a str {
    let at = chunk.find(key).expect("gate key") + key.len();
    chunk[at..].lines().next().expect("gate value").trim().trim_end_matches(',').trim_matches('"')
}

/// `(cmp immediate, branch mnemonic)` for each gate body listed in the packet records.
fn gate_rows(records: &str) -> Vec<(u8, String)> {
    records
        .split("\"body\": ")
        .skip(1)
        .map(|chunk| {
            let imm = gate_field(chunk, "\"cmp_imm\": ").parse::<u8>().expect("cmp_imm");
            (imm, gate_field(chunk, "\"branch\": ").to_owned())
        })
        .collect()
}

/// Whether the native body reads static 0x64fdbb0 for a given `+0x72` tag: the set loads sit on the
/// fall-through of the branch after the compare, so `jne` reads it only when the tag equals the
/// immediate and `je` only when it differs.
fn native_reads_gated_set(rows: &[(u8, String)], tag: u8) -> bool {
    rows.iter().all(|(imm, branch)| match branch.as_str() {
        "jne" => tag == *imm,
        "je" => tag != *imm,
        other => panic!("unexpected gate branch {other}"),
    })
}

fn gated_model_matches(records: &str) -> bool {
    let rows = gate_rows(records);
    rows.len() == 2
        && (0u8..=3).all(|tag| {
            let chain = ChainKind::from_byte(tag).expect("chain tag");
            gated_tag3_addresses(chain).is_some() == native_reads_gated_set(&rows, tag)
        })
}

#[test]
fn gated_selector_matches_the_binary_derived_gate_records() {
    let rows = gate_rows(GATE_RECORDS);
    assert_eq!(rows, vec![(3, "jne".to_owned()), (3, "jne".to_owned())]);
    assert!(gated_model_matches(GATE_RECORDS));
}

#[test]
fn gate_record_comparison_rejects_an_inverted_or_shifted_gate() {
    // Negative controls: the model must disagree with a record whose branch is inverted or whose
    // immediate names another chain.
    assert!(!gated_model_matches(&GATE_RECORDS.replacen("\"branch\": \"jne\"", "\"branch\": \"je\"", 1)));
    assert!(!gated_model_matches(&GATE_RECORDS.replacen("\"cmp_imm\": 3", "\"cmp_imm\": 2", 1)));
    assert!(!gated_model_matches(&GATE_RECORDS.replacen("\"cmp_imm\": 3", "\"cmp_imm\": 0", 2)));
}

/// The cold replay runs the #115 Once and BTreeSet code through publication.
#[test]
fn published_keys_and_both_gated_loops_match_node_115() {
    const KEYS: &str = include_str!(
        "../../../research/work-items/RE-010-node115-chain-ext-address-sets/cold-keys.tsv"
    );
    let mut rows = KEYS.lines().skip(1);
    for entry in ["0x46f3fc0", "0x46f40b0", "0x2aeb90a", "0x2cb6f2a"] {
        let gated = matches!(entry, "0x2aeb90a" | "0x2cb6f2a");
        for tag in 1..=3 {
            let chain = ChainKind::from_byte(tag).unwrap();
            let keys: &[Address] = match entry {
                "0x46f3fc0" => chain_addresses(chain).unwrap(),
                "0x46f40b0" => chain_wrapper_addresses(chain).unwrap(),
                _ if tag == 3 => gated_tag3_addresses(chain).unwrap(),
                _ => {
                    assert_eq!(gated_tag3_addresses(chain), None);
                    continue;
                }
            };
            for (i, key) in keys.iter().enumerate() {
                let expected = format!("{entry}\t{tag}\t{i}\t{}", hex(key));
                assert_eq!(rows.next(), Some(expected.as_str()));
                if gated {
                    assert_eq!(is_gated_tag3_address(chain, key), Some(true));
                    for byte in 0..20 {
                        let mut neighbor = *key;
                        neighbor[byte] ^= 1;
                        assert_eq!(is_gated_tag3_address(chain, &neighbor), Some(false));
                    }
                }
            }
        }
    }
    assert!(rows.next().is_none());
}
