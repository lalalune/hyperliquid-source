//! Synthetic writer-shaped file. Unknown values are deliberately nil.
//! Only compare the pinned subtrees from the independent reference encoder.
use node115_abci::abci_hash::{CaptureSlot, ReductionNode, encode_reduction_node};
use node115_abci::state::{
    state_file::{Layout, read_state_file},
    state_file_inputs::InputError,
};

const FILE: &[u8] =
    include_bytes!("../../../research/work-items/RE-012-i11358-pair23-A-named-inputs/named.rmp");
const ORACLE: &str =
    include_str!("../../../research/work-items/RE-012-i11358-pair23-A-named-inputs/oracle.tsv");

fn encoded(node: &ReductionNode) -> String {
    encode_reduction_node(node)
        .unwrap()
        .into_iter()
        .map(|n| format!("{n:02x}"))
        .collect()
}

#[test]
fn named_subtrees_match_the_independent_serialized_oracle() {
    let inputs = read_state_file(FILE).unwrap().root_inputs().unwrap();
    assert_eq!(inputs.height, 30);
    assert!(inputs.slots[0].is_none());
    let mut actual = String::new();
    for (index, field) in inputs.slots.iter().enumerate() {
        if let Some(slot) = field {
            let CaptureSlot::Value(node) = slot else {
                panic!("invented empty capture {index}")
            };
            actual.push_str(&format!("exchange\t{index}\t{}\n", encoded(node)));
        }
    }
    for (index, field) in inputs.locus.iter().enumerate() {
        if let Some(node) = field {
            actual.push_str(&format!("locus\t{index}\t{}\n", encoded(node)));
        }
    }
    assert_eq!(actual, ORACLE);
    assert_eq!(inputs.slots.iter().flatten().count(), 32);
    assert_eq!(inputs.locus.iter().flatten().count(), 6);
}

#[test]
fn unknown_is_not_nil_and_nil_is_not_zero() {
    let mut state = read_state_file(FILE).unwrap();
    let nil = state.root_inputs().unwrap();
    state.exchange.fields[13] = Some(&[0]);
    state.exchange.fields[26] = Some(&[0xc0]);
    state.exchange.fields[54] = Some(&[0xc0]);
    let changed = state.root_inputs().unwrap();
    for index in 0..59 {
        assert_eq!(
            nil.slots[index] != changed.slots[index],
            [13, 26, 54].contains(&index)
        );
    }
    // Rename three known keys to ignored names in the actual file.
    let mut bytes = FILE.to_vec();
    for key in [
        "scheduled_freeze_height",
        "register_token_gas_auction",
        "pmi",
    ] {
        let pos = bytes
            .windows(key.len())
            .position(|s| s == key.as_bytes())
            .unwrap();
        bytes[pos] = b'X';
    }
    let absent = read_state_file(&bytes).unwrap().root_inputs().unwrap();
    for index in [13, 28, 54] {
        assert!(absent.slots[index].is_none());
    }
    assert_eq!(absent.slots.iter().flatten().count(), 29);
}

#[test]
fn signed_zero_context_and_restored_address_order() {
    let mut state = read_state_file(FILE).unwrap();
    let base = state.root_inputs().unwrap();
    state.exchange.fields[12] = Some(&[0xcb, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut addresses = state.exchange.fields[7].unwrap().to_vec();
    addresses[1..].rotate_left(44);
    state.exchange.fields[7] = Some(&addresses);
    let changed = state.root_inputs().unwrap();
    assert_eq!(base.slots[7], changed.slots[7]);
    assert_ne!(base.slots[12], changed.slots[12]);
    let mut bytes = FILE.to_vec();
    let pos = bytes.windows(6).position(|s| s == b"height").unwrap();
    bytes[pos + 6] = 31;
    let altered = read_state_file(&bytes).unwrap().root_inputs().unwrap();
    assert_eq!(altered.height, 31);
    assert_eq!(base.slots, altered.slots);
    assert_ne!(base.locus[0], altered.locus[0]);
}

#[test]
fn corrupt_values_stop_projection() {
    for (slot, raw, name) in [
        (4, &[0x92, 7, 0][..], "funding_distribute_guard"),
        (7, &[0x91, 0xa1, b'x'], "allowed_liquidators"),
        (
            12,
            &[0xcb, 0x7f, 0xf0, 0, 0, 0, 0, 0, 0],
            "max_order_distance_from_anchor",
        ),
        (15, &[0xc0], "last_hlp_cancel_time"),
        (27, b"\x82\xa3ptc\x00\xa3ptc\x01", "pvs"),
        (30, &[0x90], "spot_pair_deploy_gas_auction"),
        (42, &[0x80], "default_hip3_limits"),
        (42, &[0x96, 1, 2, 3, 4, 0, 6], "default_hip3_limits"),
        (47, &[0xc2], "initial_usdc_evm_system_balance"),
        (51, &[0xc0], "hil"),
        (54, &[0xa1, b'0'], "pmi"),
    ] {
        let mut state = read_state_file(FILE).unwrap();
        state.exchange.fields[slot] = Some(raw);
        assert_eq!(state.root_inputs(), Err(InputError::UnsupportedField(name)));
    }
    let mut state = read_state_file(FILE).unwrap();
    let mut addresses = state.exchange.fields[7].unwrap().to_vec();
    addresses.copy_within(1..45, 45);
    state.exchange.fields[7] = Some(&addresses);
    let deduplicated = state.root_inputs().unwrap();
    let mut singleton = addresses[..45].to_vec();
    singleton[0] = 0x91;
    state.exchange.fields[7] = Some(&singleton);
    assert_eq!(deduplicated.slots[7], state.root_inputs().unwrap().slots[7]);
    for (index, name) in [
        (0, "ctx"),
        (5, "chn"),
        (6, "pdl"),
        (9, "qus"),
        (13, "hcm"),
        (14, "pmu"),
    ] {
        let mut state = read_state_file(FILE).unwrap();
        state.locus.fields[index] = Some(&[0xc0]);
        assert_eq!(state.root_inputs(), Err(InputError::UnsupportedField(name)));
    }
}

#[test]
fn projection_requires_one_object_and_map_records() {
    let mut bytes = FILE.to_vec();
    bytes.push(0xc0);
    assert_eq!(
        read_state_file(&bytes).unwrap().root_inputs(),
        Err(InputError::TrailingBytes)
    );
    for locus in [true, false] {
        let mut state = read_state_file(FILE).unwrap();
        if locus {
            state.locus.layout = Layout::Array;
        } else {
            state.exchange.layout = Layout::Array;
        }
        assert_eq!(state.root_inputs(), Err(InputError::PositionalRecord));
    }
}
