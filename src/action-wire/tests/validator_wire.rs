//! Synthetic #115 records at the action serializers and signature recovery calls.
use action_wire::{
    eip712::ChainSelector,
    user::{nested::*, ContainerMode, DataMode, MultiSigPayload, NamedAction, SignedAction},
    ActionContext,
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-005-node115-validator-wire/validators.tsv");
const CONTEXT: ActionContext = ActionContext {
    chain: ChainSelector::Mainnet,
    nonce: 0x0123456789abcdef,
    vault_address: None,
    expires_after: None,
};
const COUNTS: [usize; 12] = [0, 1, 2, 3, 4, 10, 11, 1, 2, 1, 3, 1];
const VALUES: [u64; 12] = [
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
    1 << 63,
    u64::MAX,
];

fn bytes(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn block<const N: usize>(start: usize) -> [u8; N] {
    std::array::from_fn(|i| (i + start) as u8)
}

fn check_signature(sig: &Signature, n: usize) {
    assert_eq!(sig.0[64], [0, 1, 27, 28, 127, 128, 255][n % 7]);
    if n & 1 == 1 {
        assert_eq!(sig.0[..32], block::<32>(n + 1));
        assert_eq!(sig.0[32..64], block::<32>(n + 99));
    } else {
        assert_eq!(sig.0[..8], VALUES[n % 12].to_le_bytes());
        assert_eq!(sig.0[8..32], [0; 24]);
        assert_eq!(sig.0[32..40], VALUES[(n + 1) % 12].to_le_bytes());
        assert_eq!(sig.0[40..64], [0; 24]);
    }
}

fn check_fields(action: &NestedAction<'_>, case: usize) {
    let n = COUNTS[case];
    match action {
        NestedAction::ForceIncreaseEpoch {
            validators_and_signatures,
            new_active_epoch,
            nonce,
        } => {
            assert_eq!(*new_active_epoch, VALUES[case]);
            assert_eq!(*nonce, VALUES[(case + 1) % 12]);
            assert_eq!(validators_and_signatures.len(), n);
            for (j, item) in validators_and_signatures.iter().enumerate() {
                assert_eq!(item.validator, block(case + j));
                check_signature(&item.signature, case + j);
            }
        }
        NestedAction::NetChildVaultPositions {
            child_vault_addresses,
            assets,
        } => {
            assert_eq!(child_vault_addresses.len(), n);
            assert_eq!(assets.len(), COUNTS[(case + 1) % 12]);
            assert!(assets.windows(2).all(|w| w[0] < w[1]));
            for (i, address) in child_vault_addresses.iter().enumerate() {
                assert_eq!(*address, block(case + i));
            }
        }
        NestedAction::RegisterValidator {
            validator,
            signature,
            cold_user,
            cold_user_signature,
            nonce,
        } => {
            assert_eq!(*validator, block(case));
            assert_eq!(signature.r_bytes, block(case * 19));
            assert_eq!(signature.s_bytes, block(case * 19 + 32));
            assert_eq!(*cold_user, block(case + 100));
            check_signature(cold_user_signature, case);
            assert_eq!(*nonce, VALUES[case]);
        }
        NestedAction::SpotUserToggleDusting { opt_out } => assert_eq!(*opt_out, case == 1),
        NestedAction::SignValidatorSetUpdate { validator_set, .. }
        | NestedAction::VoteEthFinalizedValidatorSetUpdate(validator_set) => {
            if let NestedAction::SignValidatorSetUpdate { signature, .. } = action {
                check_signature(signature, case);
            }
            assert_eq!(validator_set.epoch, VALUES[(case + 1) % 12]);
            assert_eq!(validator_set.profiles.len(), n);
            for (j, profile) in validator_set.profiles.iter().enumerate() {
                assert_eq!(profile.value, VALUES[12 - n + j]);
                assert_eq!(profile.first, block(case + j));
                assert_eq!(profile.second, block(case + j + 100));
            }
        }
        NestedAction::ValidatorSignWithdrawal {
            user,
            destination,
            usd,
            nonce,
            signature,
        } => {
            assert_eq!(*user, block(case));
            assert_eq!(*destination, block(case + 20));
            assert_eq!((*usd, *nonce), (VALUES[case], VALUES[(case + 1) % 12]));
            check_signature(signature, case);
        }
        NestedAction::VoteEthDeposit(v) | NestedAction::L1ValidatorVoteBridgeDeposit(v) => {
            assert_eq!(v.user, block(case + 40));
            assert_eq!(v.usd, VALUES[case]);
            let id = v.eth_id;
            assert_eq!(
                [id.b, id.t, id.i],
                std::array::from_fn(|i| VALUES[(case + 1 + i) % 12])
            );
            assert_eq!(id.hash, block(case));
            assert_eq!(
                id.event,
                [
                    EthEvent::Deposit,
                    EthEvent::InvalidatedWithdrawal,
                    EthEvent::RequestedWithdrawal,
                    EthEvent::FinalizedWithdrawal,
                    EthEvent::FinalizedValidatorSetUpdate,
                    EthEvent::RequestedValidatorSetUpdateEvent
                ][case % 6]
            );
        }
        NestedAction::CSigner(value) => match value {
            CSigner::UnjailSelf => assert_eq!(case, 0),
            CSigner::JailSelf => assert_eq!(case, 1),
            CSigner::VoteJail { signer, jail_until } => {
                assert_eq!(*signer, block(case));
                let fraction = ["", ".123", ".123456", ".123456789"][case % 4];
                assert_eq!(*jail_until, format!("2024-02-29T12:41:18{fraction}"));
            }
        },
        NestedAction::FinalizeEvmContract { token, input } => {
            assert_eq!(*token, VALUES[case]);
            assert_eq!(
                *input,
                [
                    ContractInput::Create {
                        nonce: VALUES[(case + 1) % 12]
                    },
                    ContractInput::FirstStorageSlot,
                    ContractInput::CustomStorageSlot
                ][case % 3]
            );
        }
        NestedAction::UserOutcome(value) => {
            let text = if case == 0 {
                String::new()
            } else {
                format!("tagπ{case}")
            };
            let amount = text.as_str();
            let outcome = VALUES[case];
            let expected = match case % 4 {
                0 => UserOutcome::SplitOutcome { outcome, amount },
                1 => UserOutcome::MergeOutcome {
                    outcome,
                    amount: Some(amount),
                },
                2 => UserOutcome::MergeQuestion {
                    question: outcome,
                    amount: Some(amount),
                },
                _ => UserOutcome::NegateOutcome {
                    question: VALUES[(case + 1) % 12],
                    outcome,
                    amount,
                },
            };
            assert_eq!(*value, expected);
        }
        NestedAction::VoteL1Hash {
            height,
            l1_hash: hash,
            signature,
        }
        | NestedAction::VoteAbciDigest {
            height,
            abci_digest: hash,
            signature,
        } => {
            assert_eq!(*height, VALUES[case]);
            assert_eq!(*hash, block(case));
            check_signature(signature, case);
        }
        NestedAction::Liquidate { .. }
        | NestedAction::SpotDeploy(_)
        | NestedAction::PerpDeploy(_)
        | NestedAction::ValidatorL1Vote(_)
        | NestedAction::OutcomeDeploy { .. }
        | NestedAction::CValidator(_)
        | NestedAction::ValidatorL1UpdateReferenceOracle { .. }
        | NestedAction::SetGlobal { .. } => panic!("unexpected validator corpus index"),
        NestedAction::ActivateOutcomeDeployer { venue_name } => {
            assert_eq!(venue_name.is_some(), case & 1 == 0)
        }
    }
}

#[test]
fn nested_validator_and_bridge_records_match_both_signing_paths() {
    compare(CASES, 170, 15, check_fields);
}

#[test]
fn merge_amount_distinguishes_nil_empty_and_present_in_both_signing_paths() {
    let vectors = include_str!(
        "../../../research/work-items/RE-010-i3912-user-outcome-merge-amount/merge.tsv"
    );
    compare(vectors, 32, 1, |action, case| {
        let id = [0, 127, 128, u64::MAX][case / 8];
        let amount = [None, Some(""), Some("0"), Some("1.25π")][case % 4];
        let expected = if case % 8 < 4 {
            UserOutcome::MergeOutcome {
                outcome: id,
                amount,
            }
        } else {
            UserOutcome::MergeQuestion {
                question: id,
                amount,
            }
        };
        assert_eq!(action, &NestedAction::UserOutcome(expected));
    });

    for row in vectors.lines().skip(1).step_by(4) {
        for field in row.split('\t').skip(2).take(2) {
            let mut wire = bytes(field);
            assert_eq!(wire.pop(), Some(0xc0));
            wire.push(0xc2);
            assert!(NestedAction::decode(&wire).is_none());
        }
    }
    for required in [
        UserOutcome::SplitOutcome {
            outcome: 1,
            amount: "",
        },
        UserOutcome::NegateOutcome {
            question: 1,
            outcome: 2,
            amount: "",
        },
    ] {
        for mode in [ContainerMode::Map, ContainerMode::Array] {
            let mut wire = NestedAction::UserOutcome(required).encode(mode).unwrap();
            assert_eq!(wire.pop(), Some(0xa0));
            wire.push(0xc0);
            assert!(NestedAction::decode(&wire).is_none());
        }
    }
}

fn compare(cases: &str, records: usize, indices: usize, check: fn(&NestedAction<'_>, usize)) {
    let payload = MultiSigPayload {
        payload_multi_sig_user: block(21),
        outer_signer: block(41),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut variants = std::collections::BTreeSet::new();
    for line in cases.lines().skip(1) {
        let r: Vec<_> = line.split('\t').collect();
        let index: usize = r[0].parse().unwrap();
        let case: usize = r[1].parse().unwrap();
        assert!(seen.insert((index, case)));
        variants.insert(index);
        let compact = bytes(r[2]);
        let named = bytes(r[3]);
        let action =
            NestedAction::decode(&compact).unwrap_or_else(|| panic!("compact {index} case {case}"));
        assert_eq!(action.variant().index, index);
        assert_eq!(NestedAction::decode(&named).as_ref(), Some(&action));
        check(&action, case);
        let map = NamedAction::parse(&named).unwrap();
        assert_eq!(NamedAction::parse(&compact).is_some(), compact == named);
        for (i, extra) in [None, Some(payload)].into_iter().enumerate() {
            let expected = bytes(r[4 + i]);
            assert_eq!(
                map.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                expected
            );
            assert_eq!(
                action.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                expected
            );
        }
        for (mode, wire) in [
            (ContainerMode::Array, &compact),
            (ContainerMode::Map, &named),
        ] {
            assert_eq!(&action.encode(mode).unwrap(), wire);
            let signed = SignedAction {
                action: wire,
                signature: [0; 65],
                vault_address: None,
                nonce: CONTEXT.nonce,
                expires_after: None,
                is_frontend: false,
            };
            assert_eq!(
                signed.signing_body(DataMode::Binary, &mut []).unwrap(),
                named
            );
            for cut in 0..wire.len() {
                assert!(NestedAction::decode(&wire[..cut]).is_none());
            }
            let mut corrupt = wire.clone();
            corrupt[0] -= 1;
            assert!(NestedAction::decode(&corrupt).is_none());
            corrupt[0] += 1;
            corrupt.push(0xc0);
            assert!(NestedAction::decode(&corrupt).is_none());
        }
    }
    assert_eq!(seen.len(), records);
    assert_eq!(variants.len(), indices);
}

#[test]
fn profiles_registration_arrays_and_compact_child_tags_are_checked() {
    for (index, case, old, new) in [
        (30, 1, "18446744073709551615", "18446744073709551616"),
        (46, 1, "-0x", "-0X"),
        (16, 1, "R_bytes", "r_bytes"),
        (45, 0, "Deposit", "deposit"),
        (79, 1, "mergeOutcome", "mergeOutcomE"),
        (60, 2, "jail_until", "jailUntil!"),
    ] {
        let line = CASES
            .lines()
            .find(|v| v.starts_with(&format!("{index}\t{case}\t")))
            .unwrap();
        let mut body = bytes(line.split('\t').nth(3).unwrap());
        let offset = body
            .windows(old.len())
            .position(|w| w == old.as_bytes())
            .unwrap();
        body.splice(offset..offset + old.len(), new.bytes());
        assert!(NestedAction::decode(&body).is_none());
        assert!(NamedAction::parse(&body).is_none());
    }
    let row = CASES.lines().find(|v| v.starts_with("16\t0\t")).unwrap();
    let raw = bytes(row.split('\t').nth(2).unwrap());
    let offset = raw.windows(3).position(|w| w == [0xdc, 0, 32]).unwrap();
    for n in [31, 33] {
        let mut bad = raw.clone();
        bad[offset + 2] = n;
        assert!(NestedAction::decode(&bad).is_none());
    }
    let mut bad = raw;
    bad.splice(offset + 3..offset + 4, [0xcd, 1, 0]);
    assert!(NestedAction::decode(&bad).is_none());
}

const REFERENCE: &str =
    include_str!("../../../research/work-items/RE-005-node115-reference-actions/records.tsv");
const SIZES: [usize; 12] = [0, 1, 2, 3, 15, 16, 4, 0, 1, 2, 5, 16];
const ASSETS: [u32; 11] = [
    0,
    1,
    127,
    128,
    255,
    256,
    65535,
    65536,
    1 << 31,
    u32::MAX - 1,
    u32::MAX,
];

fn check_reference(action: &NestedAction<'_>, case: usize) {
    match action {
        NestedAction::Liquidate {
            user,
            default_liquidator,
            request,
        } => {
            assert_eq!(*user, block(case));
            assert_eq!(*default_liquidator, block(case + 20));
            match request {
                LiquidationRequest::Isolated { asset } => assert_eq!(*asset, ASSETS[case]),
                LiquidationRequest::Cross {
                    liquidator_to_assets: None,
                } => assert_eq!(case, 11),
                LiquidationRequest::Cross {
                    liquidator_to_assets: Some(rows),
                } => {
                    assert_eq!(rows.len(), SIZES[case - 12]);
                    for (i, row) in rows.iter().enumerate() {
                        assert_eq!(row.liquidator, [i as u8 + 1; 20]);
                        assert_eq!(row.assets, ASSETS[..(i + case) % 12]);
                    }
                }
            }
        }
        NestedAction::CValidator(value) => match value {
            CValidator::Register {
                profile,
                unjailed,
                initial_wei,
            } => {
                assert_eq!(profile.node_ip.octets(), [192, 0, 2, case as u8]);
                assert_eq!(profile.signer, block(case));
                assert_eq!(profile.commission_bps, u64::MAX - case as u64);
                assert_eq!(profile.delegations_disabled, case & 1 == 1);
                assert_eq!(*unjailed, case & 2 != 0);
                assert_eq!(*initial_wei, VALUES[case]);
            }
            CValidator::Unregister => assert_eq!(case, 8),
            CValidator::ChangeProfile {
                node_ip,
                name,
                description,
                unjailed,
                disable_delegations,
                commission_bps,
                signer,
            } => {
                let i = case - 9;
                assert_eq!(
                    node_ip.map(|ip| ip.octets()),
                    (i & 2 != 0).then_some([192, 0, 2, i as u8])
                );
                assert_eq!(name.is_none(), i & 2 != 0);
                assert_eq!(description.is_none(), i & 4 != 0);
                assert_eq!(*unjailed, i & 1 != 0);
                assert_eq!(*disable_delegations, [Some(false), Some(true), None][i % 3]);
                assert_eq!(*commission_bps, (i & 1 != 0).then_some(u64::MAX - i as u64));
                assert_eq!(*signer, (i & 4 != 0).then(|| block(i)));
            }
        },
        NestedAction::SetGlobal {
            external_perp_pxs,
            scalar_updates,
            ..
        }
        | NestedAction::ValidatorL1UpdateReferenceOracle {
            external_perp_pxs,
            scalar_updates,
            ..
        } => {
            let pxs: Vec<_> = match action {
                NestedAction::SetGlobal { pxs, .. } => {
                    pxs.iter().map(|p| (p.0.unwrap(), p.1.unwrap())).collect()
                }
                NestedAction::ValidatorL1UpdateReferenceOracle { oracle_pxs, .. } => {
                    oracle_pxs.iter().map(|p| (p.0, p.1)).collect()
                }
                _ => unreachable!(),
            };
            assert_eq!(pxs.len(), SIZES[case]);
            assert_eq!(external_perp_pxs.len(), SIZES[(case + 1) % 12]);
            for (j, (name, px)) in pxs.iter().enumerate() {
                assert_eq!(*name, format!("token-{j}"));
                assert_eq!(*px, format!("value-{case}-{j}"));
            }
            for (j, PricePair(name, px)) in external_perp_pxs.iter().enumerate() {
                assert_eq!(*name, format!("ext-{j}"));
                assert_eq!(*px, format!("price-{case}-{j}"));
            }
            assert_eq!(scalar_updates.usdt_usdc_px.is_none(), case & 1 != 0);
            assert_eq!(scalar_updates.native_px.is_none(), case & 2 != 0);
            if case == 0 {
                assert_eq!(scalar_updates.usdt_usdc_px, Some(""));
            }
        }
        _ => panic!("unexpected reference action"),
    }
}

#[test]
fn liquidation_profile_and_price_updates_match_both_signing_paths() {
    compare(REFERENCE, 73, 4, check_reference);
}

#[test]
fn tagged_requests_ip_and_price_tuples_are_strict() {
    for (index, case, old, new) in [
        (10, 1, "Isolated", "isolated"),
        (10, 13, "Cross", "cross"),
        (17, 1, "192.0.2.1", "392.0.2.1"),
        (17, 1, "Ip", "ip"),
        (17, 9, "changeProfile", "changeprofile"),
        (24, 1, "scalarUpdates", "ScalarUpdates"),
        (25, 1, "externalPerpPxs", "externalperpPxs"),
    ] {
        let line = REFERENCE
            .lines()
            .find(|v| v.starts_with(&format!("{index}\t{case}\t")))
            .unwrap();
        let mut wire = bytes(line.split('\t').nth(3).unwrap());
        let offset = wire
            .windows(old.len())
            .position(|s| s == old.as_bytes())
            .unwrap();
        wire[offset..offset + new.len()].copy_from_slice(new.as_bytes());
        assert!(NestedAction::decode(&wire).is_none());
        assert!(NamedAction::parse(&wire).is_none());
    }
    let row = REFERENCE
        .lines()
        .find(|v| v.starts_with("24\t1\t"))
        .unwrap();
    let mut body = bytes(row.split('\t').nth(2).unwrap());
    let offset = body.windows(4).position(|v| v == b"\x92\xa7to").unwrap();
    body[offset] = 0x82;
    assert!(NestedAction::decode(&body).is_none());
}
