//! Direct and multisig digests captured at #115's recovery boundary, with
//! the original compact and named bodies. The target executable is never run.
use action_wire::{
    eip712::ChainSelector,
    user::{ContainerMode, EnvelopeError, L1Action, MultiSigPayload, NamedAction},
    ActionContext,
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-005-node115-l1-action-bodies/actions.tsv");
const CHANGES: &str =
    include_str!("../../../research/work-items/RE-005-node115-l1-action-bodies/changed.tsv");
const CONTEXT: ActionContext = ActionContext {
    chain: ChainSelector::Mainnet,
    nonce: 0x0123456789abcdef,
    vault_address: None,
    expires_after: None,
};
fn payload() -> MultiSigPayload {
    MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|n| n as u8 + 21),
        outer_signer: std::array::from_fn(|n| n as u8 + 41),
    }
}
fn bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn l1_scalar_fields_maps_arrays_and_both_recovery_routes() {
    let mut seen = std::collections::BTreeSet::new();
    let mut counts = [0; 92];
    for line in CASES.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let index: usize = row[0].parse().unwrap();
        let case: usize = row[1].parse().unwrap();
        assert!(seen.insert((index, case)));
        counts[index] += 1;
        let compact = bytes(row[2]);
        let named = bytes(row[3]);
        let action = L1Action::decode(&compact)
            .unwrap_or_else(|| panic!("compact index {index} case {case}"));
        assert_eq!(action.variant().index, index);
        assert_eq!(L1Action::decode(&named), Some(action));
        assert_eq!(action.encode(ContainerMode::Array).unwrap(), compact);
        assert_eq!(action.encode(ContainerMode::Map).unwrap(), named);
        let parsed = NamedAction::parse(&named).unwrap();
        assert_eq!(parsed.l1_action(), Some(action));
        for (i, extra) in [None, Some(payload())].into_iter().enumerate() {
            let digest = bytes(row[4 + i]);
            assert_eq!(
                action.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                digest
            );
            assert_eq!(
                parsed.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                digest
            );
        }
        for mut raw in [named, compact] {
            for cut in 0..raw.len() {
                assert!(L1Action::decode(&raw[..cut]).is_none());
            }
            raw[0] -= 1;
            assert!(L1Action::decode(&raw).is_none());
            raw[0] += 1;
            raw.push(0xc0);
            assert!(L1Action::decode(&raw).is_none());
        }
    }
    assert_eq!(seen.len(), 297);
    assert_eq!(counts.iter().filter(|&&v| v != 0).count(), 39);
    assert_eq!(counts[37], 21);
}

#[test]
fn every_changed_native_field_changes_the_typed_record() {
    let mut fields = std::collections::BTreeSet::new();
    for line in CHANGES.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        assert!(fields.insert((row[0], row[1])));
        let reference = CASES
            .lines()
            .skip(1)
            .map(|l| l.split('\t').collect::<Vec<_>>())
            .find(|r| r[0] == row[0] && r[1] == "7")
            .unwrap();
        let original = bytes(reference[3]);
        let changed = bytes(row[3]);
        let a = L1Action::decode(&original).unwrap();
        let b = L1Action::decode(&changed).unwrap();
        assert_eq!(a.variant(), b.variant());
        assert_ne!(a, b, "field {}", row[2]);
        assert_ne!(
            a.signing_digest(&CONTEXT, None),
            b.signing_digest(&CONTEXT, None)
        );
        if row[0] == "81" && row[2] == "u144" {
            assert_eq!(
                b.signing_digest(&CONTEXT, None),
                Err(EnvelopeError::NonceMismatch)
            );
            assert!(b.signing_digest(&CONTEXT, Some(payload())).is_ok());
        }
    }
    assert_eq!(fields.len(), 89);
}

/// #115 writes an absent flag of `vaultModify` as nil in its place (the
/// `Serialize` and `Deserialize` of `VaultModifyAction`, which
/// `RE-005-i3912-alt-serializers-u16` and `RE-010-alt-action-deserializers` match).
#[test]
fn an_absent_vault_flag_is_nil() {
    let action = L1Action::VaultModify {
        vault_address: [0; 20],
        allow_deposits: None,
        always_close_on_withdraw: Some(true),
    };
    for mode in [ContainerMode::Map, ContainerMode::Array] {
        let bytes = action.encode(mode).unwrap();
        assert_eq!(L1Action::decode(&bytes), Some(action));
        assert_eq!(bytes.iter().filter(|&&b| b == 0xc0).count(), 1);
        assert_eq!(bytes.last(), Some(&0xc3));
    }
    let named = action.encode(ContainerMode::Map).unwrap();
    let key = b"\xadallowDeposits\xc0";
    assert!(named.windows(key.len()).any(|w| w == key));
}

#[test]
fn optional_omission_nil_and_signed_boundaries_are_distinct() {
    let bare = b"\x91\xaescheduleCancel";
    assert_eq!(
        L1Action::decode(bare),
        Some(L1Action::ScheduleCancel { time: None })
    );
    assert_eq!(
        L1Action::decode(b"\x92\xaescheduleCancel\x00"),
        Some(L1Action::ScheduleCancel { time: Some(0) })
    );
    assert_eq!(
        L1Action::decode(b"\x92\xb1validatorL1Status\xc0"),
        Some(L1Action::ValidatorL1Status { v: None })
    );
    for wrong in [
        b"\x92\xaescheduleCancel\xc0".as_slice(),
        b"\x91\xb1validatorL1Status",
        b"\x91\xa4noop",
        b"\x92\xa9cDeposit2\xff",
        b"\x92\xa9cDeposit2\xcc\x01",
        b"\x92\xadevmUserModify\x01",
        b"\x93\xaatwapCancel\xcf\x00\x00\x00\x01\x00\x00\x00\x00\x01",
    ] {
        assert!(L1Action::decode(wrong).is_none());
    }
    let signed = [
        i64::MIN,
        -2147483649,
        -2147483648,
        -32769,
        -32768,
        -129,
        -128,
        -33,
        -32,
        -1,
        0,
        1,
        127,
        128,
        255,
        256,
        65535,
        65536,
        4294967295,
        4294967296,
        i64::MAX,
    ];
    for line in CASES.lines().filter(|l| l.starts_with("37\t")) {
        let row: Vec<_> = line.split('\t').collect();
        let case: usize = row[1].parse().unwrap();
        let raw = bytes(row[2]);
        let L1Action::UpdateIsolatedMargin { ntli, .. } = L1Action::decode(&raw).unwrap() else {
            panic!()
        };
        assert_eq!(ntli, signed[case]);
    }
    let mut invalid = L1Action::UpdateIsolatedMargin {
        asset: 1,
        is_buy: false,
        ntli: 0,
    }
    .encode(ContainerMode::Array)
    .unwrap();
    invalid.pop();
    for suffix in [
        b"\xd0\xff".as_slice(),
        b"\xd0\x01",
        b"\xcf\x80\x00\x00\x00\x00\x00\x00\x00",
    ] {
        assert!(L1Action::decode(&[&invalid[..], suffix].concat()).is_none());
    }
}
