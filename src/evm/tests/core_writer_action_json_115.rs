//! Replays the JSON that node #115's `Action` writer `0x36aef70` emitted for the element the
//! CoreWriter parser `0x38bf120` pushed (both interpreted, never executed), recorded in
//! `research/work-items/RE-011-i3918-corewriter-action-json/cases.tsv`, against the independently
//! authored `evm::core_writer_action` model.

use std::collections::BTreeMap;
use std::path::PathBuf;

use evm::core_writer_action::{core_writer_action_json, core_writer_action_variant, HyperliquidChain};

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn core_writer_action_json_matches_node115_writer() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-011-i3918-corewriter-action-json/cases.tsv");
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    assert_eq!(
        lines.next().unwrap(),
        "name\taction_id\tctx58\traw_hex\toutcome\ttag_word\trust_variant\tjson"
    );
    let mut per_action = BTreeMap::<u32, usize>::new();
    let mut checked = 0;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        assert_eq!(f[4], "pushed", "{}", f[0]);
        let action: u32 = f[1].parse().unwrap();
        let chain = HyperliquidChain::from_context_byte(f[2].parse().unwrap()).unwrap();
        let (tag, variant, kind) = core_writer_action_variant(action).unwrap();
        assert_eq!(f[5], format!("{tag:#x}"), "{}", f[0]);
        assert_eq!(f[6], variant, "{}", f[0]);
        let json = core_writer_action_json(&decode_hex(f[3]), chain);
        assert_eq!(json.as_deref(), Some(f[7]), "{}", f[0]);
        assert!(f[7].starts_with(&format!("{{\"type\":\"{kind}\"")), "{}", f[0]);
        *per_action.entry(action).or_default() += 1;
        checked += 1;
    }
    assert_eq!(per_action.len(), 16, "every active action id is covered");
    assert!(checked >= 100, "{checked}");
}

#[test]
fn refused_and_inactive_actions_build_nothing() {
    // Action 14 is the reject slot of jump table 0x79e340; 0 and 18 are outside it.
    for id in [0u32, 14, 18] {
        assert!(core_writer_action_variant(id).is_none());
        let raw = [1u8, 0, 0, id as u8];
        assert!(core_writer_action_json(&raw, HyperliquidChain::Mainnet).is_none());
    }
    // Action 15 operation 4 is refused after decoding (`cmp ecx, 4; jae` at 0x38bf68e).
    let mut raw = vec![1u8, 0, 0, 15];
    for value in [4u8, 1, 1] {
        let mut word = [0u8; 32];
        word[31] = value;
        raw.extend_from_slice(&word);
    }
    assert!(core_writer_action_json(&raw, HyperliquidChain::Local).is_none());
    assert_eq!(HyperliquidChain::from_context_byte(4), None);
}

#[test]
fn send_asset_from_main_account_has_null_from_sub_account() {
    // Action 13 from the main account encodes `fromSubAccount` as the zero
    // address; the field is an `Option<Address>`, so it serializes as null,
    // not as "0x0000000000000000000000000000000000000000".
    let mut raw = vec![1u8, 0, 0, 13];
    let word = |raw: &mut Vec<u8>, value: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&value.to_be_bytes());
        raw.extend_from_slice(&w);
    };
    let mut destination = [0u8; 32];
    destination[12] = 0x11;
    raw.extend_from_slice(&destination);
    raw.extend_from_slice(&[0u8; 32]); // fromSubAccount = address(0)
    word(&mut raw, 0); // sourceDexOrSpot
    word(&mut raw, u64::from(u32::MAX)); // destinationDexOrSpot = spot (null)
    word(&mut raw, 1); // token
    word(&mut raw, 100); // wei
    assert_eq!(
        core_writer_action_json(&raw, HyperliquidChain::Mainnet).as_deref(),
        Some(
            "{\"type\":\"SystemSendAssetAction\",\"destination\":\"0x1100000000000000000000000000000000000000\",\"fromSubAccount\":null,\"sourceDexOrSpot\":0,\"destinationDexOrSpot\":null,\"token\":1,\"wei\":100}"
        )
    );
}
