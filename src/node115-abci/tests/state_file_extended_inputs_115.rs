//! #11359 extended named MessagePack state-file root projection tests.
//!
//! Validates all 9 additional Exchange slots (19, 21, 22, 34, 35, 36, 40, 49, 52
//! => 41/59) and Locus child 4 `ust` (7/16) against the recovered #115 visitor
//! rules, empty/absent separation, ordering semantics, and fail-closed corrupt
//! encodings.
use node115_abci::abci_hash::{
    Blake3Hasher, CaptureSlot, ReductionNode, ReductionRow, blake3_hash, encode_reduction_node,
    signature_tracker::PackedDateTime,
};
use node115_abci::lt_hash::LtHashes;
use node115_abci::state::{
    state_file::{StateFile, read_state_file},
    state_file_inputs::InputError,
    state_times::parse_time,
};

const FILE: &[u8] =
    include_bytes!("../../../research/work-items/RE-012-i11358-pair23-A-named-inputs/named.rmp");

const EXTENDED_EXCHANGE_SLOTS: [usize; 25] = [
    1, 2, 3, 6, 8, 9, 10, 18, 19, 21, 22, 32, 34, 35, 36, 39, 40, 41, 48, 49, 52, 53, 56, 57, 58,
];
const EXTENDED_LOCUS_CHILDREN: [usize; 10] = [1, 2, 3, 4, 7, 8, 10, 11, 12, 15];

fn mp_str(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() + 3);
    if b.len() < 32 {
        out.push(0xa0 | (b.len() as u8));
    } else if b.len() <= u8::MAX as usize {
        out.push(0xd9);
        out.push(b.len() as u8);
    } else {
        out.push(0xda);
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(b);
    out
}

fn mp_bin(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 3);
    assert!(b.len() <= u8::MAX as usize);
    out.push(0xc4);
    out.push(b.len() as u8);
    out.extend_from_slice(b);
    out
}

fn mp_u64(v: u64) -> Vec<u8> {
    if v <= 0x7f {
        vec![v as u8]
    } else if v <= u8::MAX as u64 {
        vec![0xcc, v as u8]
    } else if v <= u16::MAX as u64 {
        let mut out = vec![0xcd];
        out.extend_from_slice(&(v as u16).to_be_bytes());
        out
    } else if v <= u32::MAX as u64 {
        let mut out = vec![0xce];
        out.extend_from_slice(&(v as u32).to_be_bytes());
        out
    } else {
        let mut out = vec![0xcf];
        out.extend_from_slice(&v.to_be_bytes());
        out
    }
}

fn mp_i64(v: i64) -> Vec<u8> {
    if v >= 0 {
        mp_u64(v as u64)
    } else if v >= -32 {
        vec![v as i8 as u8]
    } else {
        let mut out = vec![0xd3];
        out.extend_from_slice(&v.to_be_bytes());
        out
    }
}

fn mp_f64_bits(bits: u64) -> Vec<u8> {
    let mut out = vec![0xcb];
    out.extend_from_slice(&bits.to_be_bytes());
    out
}

fn mp_bool(b: bool) -> Vec<u8> {
    vec![if b { 0xc3 } else { 0xc2 }]
}

fn mp_nil() -> Vec<u8> {
    vec![0xc0]
}

fn mp_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    if items.len() < 16 {
        out.push(0x90 | (items.len() as u8));
    } else {
        out.push(0xdc);
        out.extend_from_slice(&(items.len() as u16).to_be_bytes());
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn mp_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    if entries.len() < 16 {
        out.push(0x80 | (entries.len() as u8));
    } else {
        out.push(0xde);
        out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    }
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

fn mp_addr_hex(addr: &[u8; 20]) -> Vec<u8> {
    let hex: String = addr.iter().map(|b| format!("{b:02x}")).collect();
    mp_str(&format!("0x{hex}"))
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn word(n: u64) -> ReductionNode {
    leaf(&n.to_le_bytes())
}

fn branch(rows: impl IntoIterator<Item = (u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}

fn time_leaf_bytes(text: &str) -> [u8; 12] {
    let t = parse_time(text).unwrap();
    PackedDateTime {
        date: t.date.packed,
        secs: t.seconds_of_day,
        frac: t.nanoseconds,
    }
    .leaf_bytes()
}

fn base_state_without_extended<'a>() -> StateFile<'a> {
    let mut state = read_state_file(FILE).unwrap();
    // named.rmp places 0xc0 (nil) in all unexamined slots; clear the 10+6 extended
    // fields to None so absent vs present semantics can be tested cleanly.
    for slot in EXTENDED_EXCHANGE_SLOTS {
        state.exchange.fields[slot] = None;
    }
    for child in EXTENDED_LOCUS_CHILDREN {
        state.locus.fields[child] = None;
    }
    state
}

#[test]
fn named_rmp_nils_fail_closed_on_extended_while_absent_stays_none() {
    // named.rmp deliberately puts nil (0xc0) in unexamined slots; root_inputs()
    // ignores them (32/59, 6/16), while root_inputs_extended() refuses nil on
    // slot 1 (`perp_dexs`).
    let raw = read_state_file(FILE).unwrap();
    assert_eq!(raw.root_inputs().unwrap().slots.iter().flatten().count(), 32);
    assert_eq!(
        raw.root_inputs_extended(),
        Err(InputError::UnsupportedField("perp_dexs"))
    );

    // When all 9+1 extended fields are absent (None), extended matches base
    // exactly and never invents empty subtrees.
    let absent = base_state_without_extended();
    let base_out = absent.root_inputs().unwrap();
    let ext_out = absent.root_inputs_extended().unwrap();
    assert_eq!(base_out, ext_out);
    assert_eq!(ext_out.slots.iter().flatten().count(), 32);
    assert_eq!(ext_out.locus.iter().flatten().count(), 6);
    for slot in EXTENDED_EXCHANGE_SLOTS {
        assert!(ext_out.slots[slot].is_none());
    }
    for child in EXTENDED_LOCUS_CHILDREN {
        assert!(ext_out.locus[child].is_none());
    }
}

#[test]
fn empty_collections_emit_exact_node115_shapes() {
    let mut state = base_state_without_extended();
    let empty_map = mp_map(&[]);
    let empty_arr = mp_array(&[]);
    let empty_hl = mp_map(&[(mp_str("spot_to_range"), mp_map(&[]))]);
    let empty_ms = mp_map(&[(mp_str("user_to_multi_sig_signers"), mp_map(&[]))]);
    let empty_sl = mp_map(&[]);
    let empty_v48 = mp_map(&[(
        mp_str("risk_free_rate"),
        mp_map(&[
            (mp_str("v"), mp_map(&[])),
            (mp_str("m"), mp_nil()),
            (
                mp_str("b"),
                mp_map(&[
                    (mp_str("last_bucket"), mp_u64(0)),
                    (mp_str("bucket_millis"), mp_u64(1000)),
                ]),
            ),
        ]),
    )]);
    let empty_msc = mp_map(&[
        (mp_str("apw"), mp_f64_bits(0)),
        (mp_str("ape"), mp_bool(false)),
        (mp_str("tse"), mp_bool(false)),
        (mp_str("mts"), mp_u64(0)),
        (mp_str("nts"), mp_u64(0)),
        (mp_str("uts"), mp_map(&[])),
        (mp_str("scri"), mp_bool(false)),
    ]);
    let empty_agent = mp_map(&[
        (mp_str("user_to_main_agent"), mp_array(&[])),
        (mp_str("user_to_extra_agents"), mp_array(&[])),
        (mp_str("agent_to_user"), mp_array(&[])),
        (mp_str("address_to_nonce_set"), mp_array(&[])),
        (mp_str("user_to_pending_agent_removals"), mp_array(&[])),
    ]);
    let empty_sub = mp_map(&[
        (mp_str("user_to_sub_accounts"), mp_array(&[])),
        (mp_str("sub_account_to_master"), mp_array(&[])),
    ]);
    let empty_twap = mp_map(&[
        (mp_str("running_heap"), mp_array(&[])),
        (mp_str("user_to_id_to_state"), mp_map(&[])),
        (mp_str("user_to_id_to_waiting"), mp_map(&[])),
    ]);
    let empty_sig = mp_map(&[
        (
            mp_str("tracker"),
            mp_map(&[
                (mp_str("name"), mp_str("lhvt")),
                (
                    mp_str("hsc"),
                    mp_map(&[(mp_str("q"), mp_f64_bits(0)), (mp_str("i"), mp_f64_bits(0))]),
                ),
                (mp_str("i"), mp_map(&[])),
            ]),
        ),
        (mp_str("qrs"), mp_array(&[])),
        (mp_str("highest_quorum_height"), mp_u64(0)),
        (mp_str("htm"), mp_map(&[])),
        (mp_str("adu"), mp_f64_bits(0)),
        (
            mp_str("h"),
            mp_map(&[(mp_str("q"), mp_bool(false)), (mp_str("l"), mp_nil())]),
        ),
    ]);
    let empty_emsc = mp_map(&[
        (mp_str("uta"), mp_map(&[])),
        (
            mp_str("mou"),
            mp_map(&[
                (mp_str("u"), mp_array(&[mp_array(&[]), mp_array(&[]), mp_array(&[])])),
                (mp_str("l"), mp_str("Oracle")),
            ]),
        ),
    ]);
    let empty_staking = mp_map(&[
        (mp_str("epoch_states"), mp_map(&[])),
        (mp_str("active_epoch"), mp_u64(0)),
        (
            mp_str("cur_epoch_state"),
            mp_map(&[
                (mp_str("validator_states"), mp_map(&[])),
                (mp_str("start_time"), mp_str("1970-01-01T00:00:00")),
            ]),
        ),
        (mp_str("cur_epoch"), mp_u64(0)),
        (mp_str("epoch_duration_seconds"), mp_u64(60)),
        (mp_str("allowed_validators"), mp_array(&[])),
    ]);
    let empty_pt = mp_map(&[
        (mp_str("gpa"), mp_nil()),
        (mp_str("gpc"), mp_map(&[(mp_str("gm"), mp_u64(1))])),
        (mp_str("pgp"), mp_array(&[])),
        (
            mp_str("prp"),
            mp_map(&[
                (mp_str("d"), mp_f64_bits(0)),
                (mp_str("D"), mp_f64_bits(0)),
                (mp_str("r"), mp_f64_bits(0)),
                (mp_str("b"), mp_nil()),
                (mp_str("a"), mp_bool(false)),
                (mp_str("A"), mp_nil()),
            ]),
        ),
        (mp_str("mdb"), mp_u64(0)),
    ]);

    state.exchange.fields[3] = Some(&empty_agent);
    state.exchange.fields[6] = Some(&empty_sub);
    state.exchange.fields[9] = Some(&empty_staking);
    state.exchange.fields[18] = Some(&empty_twap);
    state.exchange.fields[19] = Some(&empty_map);
    state.exchange.fields[21] = Some(&empty_map);
    state.exchange.fields[22] = Some(&empty_hl);
    state.exchange.fields[34] = Some(&empty_map);
    state.exchange.fields[35] = Some(&empty_ms);
    state.exchange.fields[36] = Some(&empty_map);
    state.exchange.fields[40] = Some(&empty_sl);
    state.exchange.fields[48] = Some(&empty_v48);
    state.exchange.fields[49] = Some(&empty_map);
    state.exchange.fields[52] = Some(&empty_arr);
    state.exchange.fields[53] = Some(&empty_pt);
    const FTR_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/populated-locus-3.rmp"
    );
    const BLP_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/populated-locus-8.rmp"
    );
    state.exchange.fields[56] = Some(&empty_sig);
    state.exchange.fields[57] = Some(&empty_sig);
    const PERP_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-perp-checkpoint/populated-1.rmp"
    );
    const PERP_ALT: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-perp-checkpoint/alternate-1.rmp"
    );
    const SPOT_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-spot-checkpoint/populated-2.rmp"
    );
    const SPOT_VARIANTS: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-spot-checkpoint/variants-2.rmp"
    );
    const BRIDGE2_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-bridge-checkpoint/populated-8.rmp"
    );
    const CSTAKING_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-stake-checkpoint/populated-10.rmp"
    );
    const CLS_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-clearing-checkpoint/locus-populated-1.rmp"
    );
    const CLS_ALT: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-clearing-checkpoint/locus-alternate-1.rmp"
    );
    const SCL_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-spot-clearing-checkpoint/locus-populated-2.rmp"
    );
    const V32_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-32.rmp"
    );
    const V32_ALT: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/alternate-32.rmp"
    );
    const V39_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-39.rmp"
    );
    const V39_ALT: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/alternate-39.rmp"
    );
    const HYPER_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/populated-31.rmp"
    );
    const HYPER_GENESIS: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/genesis-31.rmp"
    );
    const DELAYER_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/populated-41.rmp"
    );
    const DELAYER_ALT: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/alternate-41.rmp"
    );
    state.exchange.fields[1] = Some(PERP_POP);
    state.exchange.fields[2] = Some(SPOT_POP);
    state.exchange.fields[8] = Some(BRIDGE2_POP);
    state.exchange.fields[10] = Some(CSTAKING_POP);
    state.exchange.fields[31] = Some(HYPER_POP);
    state.exchange.fields[32] = Some(V32_POP);
    state.exchange.fields[39] = Some(V39_POP);
    state.exchange.fields[41] = Some(DELAYER_POP);
    state.exchange.fields[58] = Some(&empty_emsc);
    state.locus.fields[1] = Some(CLS_POP);
    state.locus.fields[2] = Some(SCL_POP);
    state.locus.fields[3] = Some(FTR_POP);
    state.locus.fields[4] = Some(&empty_arr);
    state.locus.fields[7] = Some(&empty_map);
    state.locus.fields[8] = Some(BLP_POP);
    state.locus.fields[10] = Some(&empty_map);
    state.locus.fields[11] = Some(&empty_arr);
    state.locus.fields[12] = Some(&empty_map);
    state.locus.fields[15] = Some(&empty_msc);

    let out = state.root_inputs_extended().unwrap();
    assert_eq!(out.slots.iter().flatten().count(), 58);
    assert!(out.slots[1].is_some());
    assert!(out.slots[2].is_some());
    assert!(out.slots[31].is_none(), "slot 31 must stay absent without RocksDB LtHashes");
    assert!(out.slots[32].is_some());
    assert!(out.slots[39].is_some());
    assert!(out.slots[41].is_some());
    let mut lt_hashes = LtHashes::default();
    lt_hashes.accounts_hash.n_elements = 7;
    lt_hashes.accounts_hash.n_bytes = 256;
    lt_hashes.accounts_hash.hash[0] = 0x42;
    let out_evm = state
        .root_inputs_extended_with_evm_lt_hashes(Some(&lt_hashes))
        .unwrap();
    assert_eq!(out_evm.slots.iter().flatten().count(), 59);
    assert!(out_evm.slots[31].is_some());
    assert!(out_evm.slots[41].is_some());
    {
        let mut alt = state.clone();
        alt.exchange.fields[1] = Some(PERP_ALT);
        alt.exchange.fields[2] = Some(SPOT_VARIANTS);
        alt.exchange.fields[31] = Some(HYPER_GENESIS);
        alt.exchange.fields[32] = Some(V32_ALT);
        alt.exchange.fields[39] = Some(V39_ALT);
        alt.exchange.fields[41] = Some(DELAYER_ALT);
        let alt_out = alt
            .root_inputs_extended_with_evm_lt_hashes(Some(&lt_hashes))
            .unwrap();
        assert_eq!(alt_out.slots.iter().flatten().count(), 59);
        assert!(alt_out.slots[1].is_some());
        assert!(alt_out.slots[2].is_some());
        assert!(alt_out.slots[31].is_some());
        assert!(alt_out.slots[32].is_some());
        assert!(alt_out.slots[39].is_some());
        assert!(alt_out.slots[41].is_some());
        assert_ne!(alt_out.slots[1], out_evm.slots[1]);
        assert_ne!(alt_out.slots[2], out_evm.slots[2]);
        assert_ne!(alt_out.slots[31], out_evm.slots[31]);
        assert_ne!(alt_out.slots[32], out_evm.slots[32]);
        assert_ne!(alt_out.slots[39], out_evm.slots[39]);
        assert_ne!(alt_out.slots[41], out_evm.slots[41]);
    }
    // Exhaustively project EVERY #115-replayed action in RE-009 timers-checkpoint actions.tsv
    // (all 92 recovered Action variants & sub-arms!).
    {
        let actions_tsv = include_str!(
            "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/actions.tsv"
        );
        let a1 = [0x11u8; 20];
        let mut count = 0usize;
        for row in actions_tsv.lines().skip(1) {
            let mut cols = row.split('\t');
            let tag = cols.next().unwrap();
            let idx = cols.next().unwrap();
            let _res = cols.next().unwrap();
            let _arm = cols.next().unwrap();
            let enc_hex = cols.next().unwrap();
            let action_bytes: Vec<u8> = (0..enc_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&enc_hex[i..i + 2], 16).unwrap())
                .collect();
            let delayed_action = mp_map(&[
                (mp_str("user"), mp_addr_hex(&a1)),
                (mp_str("action"), action_bytes),
                (
                    mp_str("id"),
                    mp_map(&[(mp_str("height"), mp_u64(30)), (mp_str("tx_index"), mp_u64(0))]),
                ),
                (mp_str("is_frontend"), mp_bool(false)),
                (mp_str("expires_after"), mp_nil()),
                (mp_str("broadcaster"), mp_map(&[(mp_str("Broadcaster"), mp_addr_hex(&a1))])),
            ]);
            let delayer_bytes = mp_map(&[
                (
                    mp_str("delayed_actions"),
                    mp_array(&[mp_array(&[
                        mp_str("2025-01-01T00:00:01"),
                        mp_array(&[delayed_action]),
                    ])]),
                ),
                (mp_str("user_to_n_delayed_actions"), mp_map(&[(mp_addr_hex(&a1), mp_u64(1))])),
                (mp_str("ldb"), mp_map(&[])),
                (mp_str("n_total_delayed_actions"), mp_u64(1)),
                (mp_str("max_n_delayed_actions"), mp_u64(100)),
                (mp_str("delay_scale"), mp_f64_bits(1.0f64.to_bits())),
            ]);
            let mut s = base_state_without_extended();
            s.exchange.fields[41] = Some(&delayer_bytes);
            let projected = s
                .root_inputs_extended()
                .unwrap_or_else(|e| panic!("action {tag} (index {idx}) failed: {e:?}"));
            let Some(CaptureSlot::Value(node)) = &projected.slots[41] else {
                panic!("action {tag} (index {idx}) missing slot 41 output");
            };
            assert!(!encode_reduction_node(node).unwrap().is_empty(), "{tag}");
            count += 1;
        }
        assert!(count >= 170, "expected >=170 action rows, got {count}");
    }
    // Exhaustively project EVERY #115-replayed row in RE-009 vote-checkpoint variants.tsv
    // (all 114 GlobalAction + Bole + ValidatorAction + 13 Outcome arms!).
    {
        let variants_tsv = include_str!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/variants.tsv"
        );
        let mut checked = (0usize, 0usize);
        for row in variants_tsv.lines().skip(1) {
            let mut cols = row.split('\t');
            let case = cols.next().unwrap();
            let slot: usize = cols.next().unwrap().parse().unwrap();
            let _raw_hex = cols.next().unwrap();
            let enc_hex = cols.next().unwrap();
            let bytes: Vec<u8> = (0..enc_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&enc_hex[i..i + 2], 16).unwrap())
                .collect();
            let mut s = base_state_without_extended();
            s.exchange.fields[slot] = Some(&bytes);
            let projected = s
                .root_inputs_extended()
                .unwrap_or_else(|e| panic!("variant {case} (slot {slot}) failed: {e:?}"));
            let Some(CaptureSlot::Value(node)) = &projected.slots[slot] else {
                panic!("variant {case} (slot {slot}) missing output");
            };
            assert!(!encode_reduction_node(node).unwrap().is_empty(), "{case}");
            match slot {
                32 => checked.0 += 1,
                39 => checked.1 += 1,
                56 | 57 => {}
                _ => panic!("unexpected slot {slot}"),
            }
        }
        assert!(checked.0 >= 114, "expected >=114 vtg variant rows, got {}", checked.0);
        assert!(checked.1 >= 20, "expected >=20 validator vote rows, got {}", checked.1);
    }
    assert_eq!(out.locus.iter().flatten().count(), 16);
    // All 16 Locus children are present, so Exchange slot 0 (`locus`) is assembled!
    let expected_slot0 = ReductionNode::Nested(
        out.locus
            .iter()
            .enumerate()
            .map(|(index, child)| ReductionRow {
                index: index as u64,
                value: child.clone().unwrap(),
            })
            .collect(),
    );
    assert_eq!(out.slots[0], Some(CaptureSlot::Value(expected_slot0)));
    for slot in [0, 3, 6, 8, 9, 10, 18, 53, 56, 57, 58] {
        let Some(CaptureSlot::Value(node)) = &out.slots[slot] else {
            panic!("slot {slot} missing");
        };
        assert!(!encode_reduction_node(node).unwrap().is_empty());
    }
    for child in [1, 2, 3, 8] {
        assert!(!encode_reduction_node(out.locus[child].as_ref().unwrap()).unwrap().is_empty());
    }

    // Swapping cls to the Hip3 alternate fixture changes both locus[1] and slot 0.
    let mut state_alt = state.clone();
    state_alt.locus.fields[1] = Some(CLS_ALT);
    let out_alt = state_alt.root_inputs_extended().unwrap();
    assert_eq!(out_alt.slots.iter().flatten().count(), 58);
    assert_eq!(out_alt.locus.iter().flatten().count(), 16);
    assert_ne!(out_alt.locus[1], out.locus[1]);
    assert_ne!(out_alt.slots[0], out.slots[0]);

    // Clearing any single Locus child keeps Exchange slot 0 (`locus`) absent (fail-closed).
    for omit in [1usize, 2] {
        let mut partial = state.clone();
        partial.locus.fields[omit] = None;
        let partial_out = partial.root_inputs_extended().unwrap();
        assert_eq!(partial_out.locus.iter().flatten().count(), 15);
        assert_eq!(partial_out.slots.iter().flatten().count(), 57);
        assert!(partial_out.slots[0].is_none());
    }

    let empty_map_node = branch([(2, word(0))]);
    let wrapped_empty_map = branch([(0, empty_map_node.clone())]);

    // Slots 19, 21, 34, 36, 49: bare empty map -> [(2, word(0))].
    for slot in [19, 21, 34, 36, 49] {
        assert_eq!(
            out.slots[slot],
            Some(CaptureSlot::Value(empty_map_node.clone())),
            "slot {slot}"
        );
    }
    // Slots 35, 40: single-child struct wrapper -> [(0, [(2, word(0))])].
    for slot in [35, 40] {
        assert_eq!(
            out.slots[slot],
            Some(CaptureSlot::Value(wrapped_empty_map.clone())),
            "slot {slot}"
        );
    }
    // Slot 48: single-child struct wrapping [empty map, optional(None), guard(0, 1000)].
    assert_eq!(
        out.slots[48],
        Some(CaptureSlot::Value(branch([(
            0,
            branch([
                (0, empty_map_node.clone()),
                (1, branch([(1, word(0))])),
                (2, branch([(0, word(0)), (1, word(1000))])),
            ]),
        )])))
    );
    // Slot 22: empty map + default ORDER_GUARD (10_512_000, 3_000).
    assert_eq!(
        out.slots[22],
        Some(CaptureSlot::Value(branch([
            (0, empty_map_node.clone()),
            (1, branch([(0, word(10_512_000)), (1, word(3_000))])),
        ])))
    );
    // Slot 52 (`oh`): empty list -> [(1, word(0))].
    assert_eq!(
        out.slots[52],
        Some(CaptureSlot::Value(branch([(1, word(0))])))
    );
    // Empty Locus maps/tables: ust (4), uaR (7), uac (11), vlt (12).
    for child in [4, 7, 11, 12] {
        assert_eq!(out.locus[child], Some(empty_map_node.clone()), "locus 0.{child}");
    }
    // Locus 10 (ctr) and 15 (msc) encode cleanly.
    for child in [10, 15] {
        assert!(!encode_reduction_node(out.locus[child].as_ref().unwrap()).unwrap().is_empty());
    }
}

#[test]
fn populated_all_ten_extended_fields_match_independent_preimages() {
    let a1 = [0x11u8; 20];
    let a2 = [0x22u8; 20];
    let a3 = [0x33u8; 20];
    let s1 = [0xaau8; 20];
    let s2 = [0xbbu8; 20];
    let t1 = "2024-06-01T12:34:56.123456789";
    let t2 = "2024-06-02T00:00:00";
    let t_epoch = "1970-01-01T00:00:00";

    // Slot 19: user_to_display_name (given in reverse key order; includes empty string)
    let f19 = mp_map(&[
        (mp_addr_hex(&a2), mp_str("bob")),
        (mp_addr_hex(&a1), mp_str("")),
    ]);
    // Slot 21: user_to_scheduled_cancel (one with time, one without; plus all-None checked below)
    let f21 = mp_array(&[
        mp_array(&[
            mp_bin(&a2),
            mp_map(&[(mp_str("t"), mp_str(t1)), (mp_str("n"), mp_u64(9))]),
        ]),
        mp_array(&[mp_addr_hex(&a1), mp_map(&[(mp_str("n"), mp_u64(4))])]),
    ]);
    // Slot 22: hyperliquidity (spot 10 -> Some(2 points), spot 5 -> None, spot 8 -> Some(0 points))
    let f22 = mp_map(&[
        (
            mp_str("spot_to_range"),
            mp_map(&[
                (
                    mp_u64(10),
                    mp_map(&[
                        (mp_str("order_sz"), mp_u64(700)),
                        (
                            mp_str("points"),
                            mp_array(&[
                                mp_map(&[(mp_str("o"), mp_u64(42)), (mp_str("p"), mp_u64(100))]),
                                mp_map(&[(mp_str("o"), mp_nil()), (mp_str("p"), mp_u64(200))]),
                            ]),
                        ),
                    ]),
                ),
                (mp_u64(5), mp_nil()),
                (
                    mp_u64(8),
                    mp_map(&[
                        (mp_str("order_sz"), mp_u64(50)),
                        (mp_str("points"), mp_array(&[])),
                    ]),
                ),
            ]),
        ),
        (
            mp_str("ensure_order_bucket_guard"),
            mp_map(&[
                (mp_str("last_bucket"), mp_u64(999)),
                (mp_str("bucket_millis"), mp_u64(5000)),
            ]),
        ),
    ]);
    // Slot 34: user_to_evm_state
    let f34 = mp_map(&[
        (
            mp_addr_hex(&a2),
            mp_map(&[
                (mp_str("g"), mp_u64(21)),
                (mp_str("t"), mp_u64(22)),
                (mp_str("b"), mp_bool(true)),
                (mp_str("T"), mp_str(t2)),
            ]),
        ),
        (
            mp_addr_hex(&a1),
            mp_map(&[(mp_str("g"), mp_u64(11)), (mp_str("b"), mp_bool(false))]),
        ),
    ]);
    // Slot 35: multi_sig_tracker (uses both authorizedUsers and authorized_users alias; unsorted members)
    let f35 = mp_map(&[(
        mp_str("user_to_multi_sig_signers"),
        mp_map(&[
            (
                mp_addr_hex(&a2),
                mp_map(&[
                    (
                        mp_str("authorized_users"),
                        mp_array(&[mp_addr_hex(&s2), mp_addr_hex(&s1), mp_addr_hex(&s1)]),
                    ),
                    (mp_str("threshold"), mp_u64(2)),
                ]),
            ),
            (
                mp_addr_hex(&a1),
                mp_map(&[
                    (mp_str("authorizedUsers"), mp_array(&[])),
                    (mp_str("threshold"), mp_u64(0)),
                ]),
            ),
        ]),
    )]);
    // Slot 36: reserve_accumulators (preserves -0.0 raw f64 bits and distinct inner spot)
    let neg_zero_bits = (-0.0f64).to_bits();
    let one_half_bits = 0.5f64.to_bits();
    let two_bits = 2.0f64.to_bits();
    let dur_bits = 60.0f64.to_bits();
    let f36 = mp_map(&[
        (
            mp_u64(7),
            mp_map(&[
                (mp_str("spot"), mp_u64(77)),
                (mp_str("order_ntl"), mp_u64(500)),
                (mp_str("max_px"), mp_f64_bits(neg_zero_bits)),
                (
                    mp_str("ema"),
                    mp_map(&[
                        (mp_str("num"), mp_f64_bits(one_half_bits)),
                        (mp_str("denom"), mp_f64_bits(two_bits)),
                        (mp_str("decay_duration"), mp_f64_bits(dur_bits)),
                        (mp_str("last_sample_time"), mp_str(t1)),
                        (mp_str("n_samples"), mp_u64(13)),
                    ]),
                ),
            ]),
        ),
        (
            mp_u64(3),
            mp_map(&[
                (mp_str("spot"), mp_u64(33)),
                (mp_str("order_ntl"), mp_u64(100)),
                (mp_str("max_px"), mp_f64_bits(two_bits)),
                (
                    mp_str("ema"),
                    mp_map(&[
                        (mp_str("num"), mp_f64_bits(neg_zero_bits)),
                        (mp_str("denom"), mp_f64_bits(one_half_bits)),
                        (mp_str("decay_duration"), mp_f64_bits(0u64)),
                        (mp_str("n_samples"), mp_u64(0)),
                    ]),
                ),
            ]),
        ),
    ]);
    // Slot 40: staking_link_tracker (only variants 0 and 2 -> index 1 omitted!)
    let f40 = mp_map(&[(
        mp_str("user_to_staking_link2"),
        mp_map(&[
            (
                mp_addr_hex(&a2),
                mp_map(&[(
                    mp_str("StakingUser"),
                    mp_map(&[(mp_str("trading_user"), mp_addr_hex(&s2))]),
                )]),
            ),
            (
                mp_addr_hex(&a1),
                mp_map(&[(
                    mp_str("Requested"),
                    mp_map(&[(mp_str("staking_user"), mp_addr_hex(&s1))]),
                )]),
            ),
        ]),
    )]);
    // Slot 49: user_to_evm_to_l1_wei_remaining
    let f49 = mp_map(&[
        (mp_addr_hex(&a2), mp_u64(900)),
        (mp_addr_hex(&a1), mp_u64(100)),
    ]);
    // Slot 52: oh (non-monotonic file order preserved; empty pxs2 + 1-triple pxs2 with long aliases)
    let px_item = |u: Option<&str>, px: u64, dpx: u64| {
        let mut entries = vec![(mp_str("px"), mp_u64(px)), (mp_str("daily_px"), mp_u64(dpx))];
        if let Some(u) = u {
            entries.push((mp_str("last_update_time"), mp_str(u)));
        }
        mp_map(&entries)
    };
    let f52 = mp_array(&[
        mp_array(&[mp_str(t2), mp_map(&[(mp_str("pxs2"), mp_array(&[]))])]),
        mp_array(&[
            mp_str(t1),
            mp_map(&[(
                mp_str("pxs2"),
                mp_array(&[mp_array(&[
                    px_item(None, 10, 11),
                    px_item(Some(t1), 20, 21),
                    px_item(Some(t2), 30, 31),
                ])]),
            )]),
        ]),
    ]);
    // Locus child 4: ust (2 rows in descending address order, negative signed C/P, enum & option)
    let ust_bytes = mp_array(&[
        mp_array(&[
            mp_addr_hex(&a3),
            mp_map(&[
                (mp_str("ln"), mp_u64(1)),
                (mp_str("R"), mp_u64(2)),
                (mp_str("C"), mp_i64(-50)),
                (mp_str("P"), mp_i64(-100)),
                (mp_str("t"), mp_str(t1)),
                (mp_str("no"), mp_u64(5)),
                (mp_str("f"), mp_bool(true)),
                (mp_str("r"), mp_u64(7)),
                (mp_str("a"), mp_str("unifiedAccount")),
                (mp_str("s"), mp_str("v")),
            ]),
        ]),
        mp_array(&[
            mp_addr_hex(&a1),
            mp_map(&[
                (mp_str("ln"), mp_u64(10)),
                (mp_str("C"), mp_i64(25)),
                (mp_str("a"), mp_u64(1)),
                (mp_str("s"), mp_nil()),
            ]),
        ]),
    ]);

    let mut state = base_state_without_extended();
    state.exchange.fields[19] = Some(&f19);
    state.exchange.fields[21] = Some(&f21);
    state.exchange.fields[22] = Some(&f22);
    state.exchange.fields[34] = Some(&f34);
    state.exchange.fields[35] = Some(&f35);
    state.exchange.fields[36] = Some(&f36);
    state.exchange.fields[40] = Some(&f40);
    state.exchange.fields[49] = Some(&f49);
    state.exchange.fields[52] = Some(&f52);
    state.locus.fields[4] = Some(&ust_bytes);

    let out = state.root_inputs_extended().unwrap();
    assert_eq!(out.slots.iter().flatten().count(), 41);
    assert_eq!(out.locus.iter().flatten().count(), 7);

    // Independently verify key preimage invariants for each of the 10 slots:
    // Slot 19: keys = a1 || a2; values = LE64(0) || LE64(3) || b"bob"
    let mut h19_k = Blake3Hasher::new();
    h19_k.update(&a1);
    h19_k.update(&a2);
    let mut h19_v = Blake3Hasher::new();
    h19_v.update(&0u64.to_le_bytes());
    h19_v.update(&3u64.to_le_bytes());
    h19_v.update(b"bob");
    assert_eq!(
        out.slots[19],
        Some(CaptureSlot::Value(branch([
            (0, ReductionNode::Leaf(h19_k.finalize())),
            (1, ReductionNode::Leaf(h19_v.finalize())),
            (2, word(2)),
        ])))
    );

    // Slot 21: a1 has None (marker 0, n=4), a2 has Some(t1) (marker 1, n=9)
    let mut h21_m = Blake3Hasher::new();
    h21_m.update(&0u64.to_le_bytes());
    h21_m.update(&1u64.to_le_bytes());
    let mut h21_n = Blake3Hasher::new();
    h21_n.update(&4u64.to_le_bytes());
    h21_n.update(&9u64.to_le_bytes());
    assert_eq!(
        out.slots[21],
        Some(CaptureSlot::Value(branch([
            (0, ReductionNode::Leaf(h19_k.finalize())),
            (
                1,
                branch([
                    (
                        0,
                        branch([
                            (0, leaf(&time_leaf_bytes(t1))),
                            (1, ReductionNode::Leaf(h21_m.finalize())),
                        ]),
                    ),
                    (1, ReductionNode::Leaf(h21_n.finalize())),
                ]),
            ),
            (2, word(2)),
        ])))
    );

    // Slot 40: variant 1 (TradingUser) omitted from child indices; only 0, 2, 3 present!
    let mut h40_tags = Blake3Hasher::new();
    h40_tags.update(&0u64.to_le_bytes());
    h40_tags.update(&2u64.to_le_bytes());
    assert_eq!(
        out.slots[40],
        Some(CaptureSlot::Value(branch([(
            0,
            branch([
                (0, ReductionNode::Leaf(h19_k.finalize())),
                (
                    1,
                    branch([
                        (0, leaf(&s1)),
                        (2, leaf(&s2)),
                        (3, ReductionNode::Leaf(h40_tags.finalize())),
                    ]),
                ),
                (2, word(2)),
            ]),
        )])))
    );

    // Slot 49: Wei map with empty unit sibling at child 1.1
    let mut h49_v = Blake3Hasher::new();
    h49_v.update(&100u64.to_le_bytes());
    h49_v.update(&900u64.to_le_bytes());
    assert_eq!(
        out.slots[49],
        Some(CaptureSlot::Value(branch([
            (0, ReductionNode::Leaf(h19_k.finalize())),
            (
                1,
                branch([(0, ReductionNode::Leaf(h49_v.finalize())), (1, leaf(&[]))])
            ),
            (2, word(2)),
        ])))
    );

    // Slot 34: check child 2 is flags [0, 1] and child 3 is times [epoch, t2]
    let mut h34_g = Blake3Hasher::new();
    h34_g.update(&11u64.to_le_bytes());
    h34_g.update(&21u64.to_le_bytes());
    let mut h34_t = Blake3Hasher::new();
    h34_t.update(&0u64.to_le_bytes());
    h34_t.update(&22u64.to_le_bytes());
    let mut h34_ts = Blake3Hasher::new();
    h34_ts.update(&time_leaf_bytes(t_epoch));
    h34_ts.update(&time_leaf_bytes(t2));
    assert_eq!(
        out.slots[34],
        Some(CaptureSlot::Value(branch([
            (0, ReductionNode::Leaf(h19_k.finalize())),
            (
                1,
                branch([
                    (0, ReductionNode::Leaf(h34_g.finalize())),
                    (1, ReductionNode::Leaf(h34_t.finalize())),
                    (2, leaf(&[0, 1])),
                    (3, ReductionNode::Leaf(h34_ts.finalize())),
                ]),
            ),
            (2, word(2)),
        ])))
    );

    // Every projected node encodes cleanly via the #115 canonical encoder.
    for slot in [19, 21, 22, 34, 35, 36, 40, 49, 52] {
        let Some(CaptureSlot::Value(node)) = &out.slots[slot] else {
            panic!("slot {slot} missing");
        };
        assert!(!encode_reduction_node(node).unwrap().is_empty());
    }
    assert!(!encode_reduction_node(out.locus[4].as_ref().unwrap()).unwrap().is_empty());

    // Insertion order sensitivity for ust (Locus 0.4) and oh (Slot 52):
    // Reversing ust rows changes Locus 0.4!
    let ust_reversed = mp_array(&[
        mp_array(&[
            mp_addr_hex(&a1),
            mp_map(&[
                (mp_str("ln"), mp_u64(10)),
                (mp_str("C"), mp_i64(25)),
                (mp_str("a"), mp_u64(1)),
                (mp_str("s"), mp_nil()),
            ]),
        ]),
        mp_array(&[
            mp_addr_hex(&a3),
            mp_map(&[
                (mp_str("ln"), mp_u64(1)),
                (mp_str("R"), mp_u64(2)),
                (mp_str("C"), mp_i64(-50)),
                (mp_str("P"), mp_i64(-100)),
                (mp_str("t"), mp_str(t1)),
                (mp_str("no"), mp_u64(5)),
                (mp_str("f"), mp_bool(true)),
                (mp_str("r"), mp_u64(7)),
                (mp_str("a"), mp_str("unifiedAccount")),
                (mp_str("s"), mp_str("v")),
            ]),
        ]),
    ]);
    let mut state_rev = base_state_without_extended();
    state_rev.locus.fields[4] = Some(&ust_reversed);
    let rev_out = state_rev.root_inputs_extended().unwrap();
    assert_ne!(out.locus[4], rev_out.locus[4]);

    // Order-independence for sorted maps: swapping f19 map entry order leaves
    // slot 19 byte-identical!
    let f19_sorted = mp_map(&[
        (mp_addr_hex(&a1), mp_str("")),
        (mp_addr_hex(&a2), mp_str("bob")),
    ]);
    let mut state_sorted = base_state_without_extended();
    state_sorted.exchange.fields[19] = Some(&f19_sorted);
    assert_eq!(
        out.slots[19],
        state_sorted.root_inputs_extended().unwrap().slots[19]
    );
}

#[test]
fn all_none_optional_subtrees_omit_payload_child() {
    let a1 = [0x11u8; 20];
    let mut state = base_state_without_extended();
    // Slot 21: all scheduled cancels have t = None -> option child 0 omitted!
    let f21 = mp_map(&[(mp_addr_hex(&a1), mp_map(&[(mp_str("n"), mp_u64(7))]))]);
    // Slot 35: all multi-sig entries have empty authorizedUsers -> members child 0 omitted!
    let f35 = mp_map(&[(
        mp_str("user_to_multi_sig_signers"),
        mp_map(&[(
            mp_addr_hex(&a1),
            mp_map(&[
                (mp_str("authorizedUsers"), mp_array(&[])),
                (mp_str("threshold"), mp_u64(1)),
            ]),
        )]),
    )]);
    // Locus 4 ust: all rows have s = None -> option child 0 omitted!
    let ust_all_none = mp_array(&[mp_array(&[mp_addr_hex(&a1), mp_map(&[])])]);

    state.exchange.fields[21] = Some(&f21);
    state.exchange.fields[35] = Some(&f35);
    state.locus.fields[4] = Some(&ust_all_none);

    let out = state.root_inputs_extended().unwrap();
    assert_eq!(
        out.slots[21],
        Some(CaptureSlot::Value(branch([
            (0, leaf(&a1)),
            (1, branch([(0, branch([(1, word(0))])), (1, word(7))])),
            (2, word(1)),
        ])))
    );
    assert_eq!(
        out.slots[35],
        Some(CaptureSlot::Value(branch([(
            0,
            branch([
                (0, leaf(&a1)),
                (1, branch([(0, branch([(1, word(0))])), (1, word(1))])),
                (2, word(1)),
            ]),
        )])))
    );
    // In ust, child 9 of value subtree must have ONLY index 1 (marker=0), not index 0!
    let ReductionNode::Nested(ust_top) = out.locus[4].as_ref().unwrap() else {
        panic!("expected nested ust");
    };
    let ReductionNode::Nested(ust_val) = &ust_top[1].value else {
        panic!("expected nested ust values");
    };
    assert_eq!(ust_val[9].index, 9);
    assert_eq!(ust_val[9].value, branch([(1, word(0))]));
}

#[test]
fn corrupt_and_trailing_extended_fields_fail_closed() {
    let a1 = [0x11u8; 20];
    let dup_19 = mp_map(&[
        (mp_addr_hex(&a1), mp_str("a")),
        (mp_addr_hex(&a1), mp_str("b")),
    ]);
    let bad_utf8_19 = mp_map(&[(mp_addr_hex(&a1), mp_bin(&[0xff, 0xfe]))]);
    let trailing_19 = [mp_map(&[]), vec![0xc0]].concat();
    let bad_time_21 = mp_map(&[(
        mp_addr_hex(&a1),
        mp_map(&[(mp_str("t"), mp_str("not-a-time"))]),
    )]);
    let zero_px_22 = mp_map(&[(
        mp_str("spot_to_range"),
        mp_map(&[(
            mp_u64(1),
            mp_map(&[
                (mp_str("order_sz"), mp_u64(1)),
                (
                    mp_str("points"),
                    mp_array(&[mp_map(&[(mp_str("p"), mp_u64(0))])]),
                ),
            ]),
        )]),
    )]);
    let bad_bool_34 = mp_map(&[(
        mp_addr_hex(&a1),
        mp_map(&[(mp_str("b"), mp_u64(1))]),
    )]);
    let missing_map_35 = mp_map(&[]);
    let neg_dur_36 = mp_map(&[(
        mp_u64(1),
        mp_map(&[
            (mp_str("spot"), mp_u64(1)),
            (mp_str("order_ntl"), mp_u64(1)),
            (mp_str("max_px"), mp_u64(1)),
            (
                mp_str("ema"),
                mp_map(&[
                    (mp_str("num"), mp_u64(1)),
                    (mp_str("denom"), mp_u64(1)),
                    (mp_str("decay_duration"), mp_f64_bits((-1.0f64).to_bits())),
                    (mp_str("n_samples"), mp_u64(1)),
                ]),
            ),
        ]),
    )]);
    let bad_var_40 = mp_map(&[(
        mp_str("user_to_staking_link2"),
        mp_map(&[(
            mp_addr_hex(&a1),
            mp_map(&[(mp_str("Unknown"), mp_map(&[]))]),
        )]),
    )]);
    let neg_wei_49 = mp_map(&[(mp_addr_hex(&a1), mp_i64(-1))]);
    let bad_arity_52 = mp_array(&[mp_array(&[
        mp_str("2024-06-01T00:00:00"),
        mp_map(&[(
            mp_str("pxs2"),
            mp_array(&[mp_array(&[mp_map(&[
                (mp_str("p"), mp_u64(1)),
                (mp_str("d"), mp_u64(2)),
            ])])]),
        )]),
    ])]);

    for (slot, raw, name) in [
        (19, dup_19.as_slice(), "user_to_display_name"),
        (19, bad_utf8_19.as_slice(), "user_to_display_name"),
        (19, trailing_19.as_slice(), "user_to_display_name"),
        (21, bad_time_21.as_slice(), "user_to_scheduled_cancel"),
        (22, zero_px_22.as_slice(), "hyperliquidity"),
        (34, bad_bool_34.as_slice(), "user_to_evm_state"),
        (35, missing_map_35.as_slice(), "multi_sig_tracker"),
        (36, neg_dur_36.as_slice(), "reserve_accumulators"),
        (40, bad_var_40.as_slice(), "staking_link_tracker"),
        (49, neg_wei_49.as_slice(), "user_to_evm_to_l1_wei_remaining"),
        (52, bad_arity_52.as_slice(), "oh"),
    ] {
        let mut state = base_state_without_extended();
        state.exchange.fields[slot] = Some(raw);
        assert_eq!(
            state.root_inputs_extended(),
            Err(InputError::UnsupportedField(name)),
            "slot {slot} ({name}) must fail closed"
        );
    }

    // Locus ust corruptions: duplicate address, bad enum variant, map instead of array, trailing byte.
    let dup_ust = mp_array(&[
        mp_array(&[mp_addr_hex(&a1), mp_map(&[])]),
        mp_array(&[mp_addr_hex(&a1), mp_map(&[])]),
    ]);
    let bad_enum_ust = mp_array(&[mp_array(&[
        mp_addr_hex(&a1),
        mp_map(&[(mp_str("a"), mp_u64(5))]),
    ])]);
    let map_ust = mp_map(&[]);
    let trailing_ust = [mp_array(&[]), vec![0xc0]].concat();
    for raw in [
        dup_ust.as_slice(),
        bad_enum_ust.as_slice(),
        map_ust.as_slice(),
        trailing_ust.as_slice(),
    ] {
        let mut state = base_state_without_extended();
        state.locus.fields[4] = Some(raw);
        assert_eq!(
            state.root_inputs_extended(),
            Err(InputError::UnsupportedField("ust"))
        );
    }

    // Corrupt controls for slots 3, 6, 9, 18, 48, 53, 56, 57, 58 + Locus 7, 10, 11, 12, 15.
    let bad_empty_map = mp_map(&[]);
    for (slot, name) in [
        (1, "perp_dexs"),
        (2, "spot_books"),
        (3, "agent_tracker"),
        (6, "sub_account_tracker"),
        (8, "bridge2"),
        (9, "staking"),
        (10, "c_staking"),
        (18, "spot_twap_tracker"),
        (32, "vtg"),
        (39, "validator_l1_vote_tracker"),
        (41, "action_delayer"),
        (48, "validator_l1_stream_tracker"),
        (53, "pt"),
        (56, "lhvt"),
        (57, "advt"),
        (58, "msc"),
    ] {
        let mut s = base_state_without_extended();
        s.exchange.fields[slot] = Some(&bad_empty_map);
        assert_eq!(
            s.root_inputs_extended(),
            Err(InputError::UnsupportedField(name)),
            "slot {slot} ({name}) must fail closed"
        );
    }
    {
        let mut s = base_state_without_extended();
        s.exchange.fields[31] = Some(&bad_empty_map);
        let lt = LtHashes::default();
        assert_eq!(
            s.root_inputs_extended_with_evm_lt_hashes(Some(&lt)),
            Err(InputError::UnsupportedField("hyper_evm"))
        );
    }

    let bad_uar = mp_map(&[(mp_addr_hex(&a1), mp_array(&[mp_str("NoSuchVariant")]))]);
    let bad_ctr = mp_map(&[(mp_str("unknown"), mp_u64(1))]);
    let bad_uac = mp_array(&[
        mp_array(&[mp_addr_hex(&a1), mp_map(&[])]),
        mp_array(&[mp_addr_hex(&a1), mp_map(&[])]),
    ]);
    let bad_vlt = mp_map(&[(mp_addr_hex(&a1), mp_map(&[]))]);
    let bad_msc = mp_map(&[(mp_str("apw"), mp_u64(1))]);
    for (idx, raw, name) in [
        (1, bad_empty_map.as_slice(), "cls"),
        (2, bad_empty_map.as_slice(), "scl"),
        (3, bad_empty_map.as_slice(), "ftr"),
        (7, bad_uar.as_slice(), "uaR"),
        (8, bad_empty_map.as_slice(), "blp"),
        (10, bad_ctr.as_slice(), "ctr"),
        (11, bad_uac.as_slice(), "uac"),
        (12, bad_vlt.as_slice(), "vlt"),
        (15, bad_msc.as_slice(), "msc"),
    ] {
        let mut s = base_state_without_extended();
        s.locus.fields[idx] = Some(raw);
        assert_eq!(
            s.root_inputs_extended(),
            Err(InputError::UnsupportedField(name)),
            "locus 0.{idx} ({name}) must fail closed"
        );
    }
}
