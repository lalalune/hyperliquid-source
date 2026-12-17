//! Synthetic results from the #115 instructions, including raw MessagePack
//! at 0x2bce570 and both digest paths for each action. See verify.py.
use action_wire::eip712::{
    find_user_signed_schema, send_multi_sig_digest, AbstractionKind, ChainSelector,
    ProposalCategory, VoteChoice, SEND_MULTI_SIG, USER_SIGNED_SCHEMAS,
};
use action_wire::rmp_signable::{connection_id, signing_digest};
use action_wire::user::{
    AddressEncoding, ContainerMode, DataMode, MultiSigPayload, UserAction, UserSignedAction,
};

macro_rules! packet {
    ($file:literal) => {
        include_str!(concat!(
            "../../../research/work-items/RE-005-node115-action-signing/",
            $file
        ))
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
    };
}

fn bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const NONCE: u64 = 0x0123456789abcdef;

fn sample(index: usize, case: usize) -> UserSignedAction<'static> {
    use UserAction::*;
    let addr = std::array::from_fn(|n| n as u8 + 1);
    let nonce = NONCE;
    let flag = case % 2 == 1;
    let action = match index {
        1 => ApproveAgent {
            agent_address: addr,
            agent_name: (case != 0).then_some("agentName-π"),
            nonce,
        },
        11 => LinkStakingUser {
            user: addr,
            is_finalize: flag,
            nonce,
        },
        29 => SpotSend {
            destination: "destination-π",
            token: "token-π",
            amount: "amount-π",
            time: nonce,
        },
        34 => TokenDelegate {
            validator: addr,
            wei: 65536,
            is_undelegate: flag,
            nonce,
        },
        40 => UsdSend {
            destination: "destination-π",
            amount: "amount-π",
            time: nonce,
        },
        48 => Withdraw {
            destination: "destination-π",
            amount: "amount-π",
            time: nonce,
        },
        49 => GovPropose {
            title: "title-π",
            description: "description-π",
            category: [
                ProposalCategory::Accelerated,
                ProposalCategory::Constitutional,
                ProposalCategory::Ecosystem,
                ProposalCategory::Electoral,
            ][case % 4],
            nonce,
        },
        50 => GovVote {
            id: std::array::from_fn(|i| i as u8),
            choice: [VoteChoice::Yes, VoteChoice::No, VoteChoice::Abstain][case % 3],
            nonce,
        },
        51 => UsdClassTransfer {
            amount: "amount-π",
            to_perp: flag,
            nonce,
        },
        53 => ConvertToMultiSigUser {
            signers: "signers-π",
            nonce,
        },
        54 => ApproveBuilderFee {
            max_fee_rate: "maxFeeRate-π",
            builder: addr,
            nonce,
        },
        61 => CWithdraw { wei: 65536, nonce },
        62 => CDeposit { wei: 65536, nonce },
        63 => CUserModify {
            extend_long_term_staking: flag,
            nonce,
        },
        69 => SendAsset {
            destination: "destination-π",
            source_dex: "sourceDex-π",
            destination_dex: "destinationDex-π",
            token: "token-π",
            amount: "amount-π",
            from_sub_account: "fromSubAccount-π",
            nonce,
        },
        73 => UserDexAbstraction {
            user: addr,
            enabled: flag,
            nonce,
        },
        75 => SendToEvmWithData {
            token: "token-π",
            amount: "amount-π",
            source_dex: "sourceDex-π",
            destination_recipient: "destinationRecipient-π",
            address_encoding: if flag {
                AddressEncoding::Base58
            } else {
                AddressEncoding::Hex
            },
            destination_chain_id: 0xfedcba98,
            gas_limit: 255,
            data: if case == 0 {
                &[]
            } else {
                &[0, 1, 255, 128, 66]
            },
            nonce,
        },
        76 => UserPortfolioMargin {
            user: addr,
            enabled: flag,
            nonce,
        },
        77 => UserSetAbstraction {
            user: addr,
            abstraction: [
                AbstractionKind::Default,
                AbstractionKind::Disabled,
                AbstractionKind::DexAbstraction,
                AbstractionKind::UnifiedAccount,
                AbstractionKind::PortfolioMargin,
            ][case],
            nonce,
        },
        85 => StakingLinkDisableTradingUser {
            trading_user: addr,
            nonce,
        },
        _ => panic!("unexpected user variant {index}"),
    };
    UserSignedAction {
        action,
        signature_chain_id_le: std::array::from_fn(|i| i as u8 + 1),
        chain: ChainSelector::from_byte((case % 4) as u8).unwrap(),
    }
}

#[test]
fn all_user_actions_match_wire_and_both_wrapper_outputs() {
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
        outer_signer: std::array::from_fn(|i| i as u8 + 41),
    };
    let mut seen = std::collections::BTreeSet::new();
    for row in packet!("actions.tsv") {
        let index = row[0].parse().unwrap();
        let case = row[1].parse().unwrap();
        assert!(seen.insert((index, case)));
        let value = sample(index, case);
        assert_eq!(value.action.variant().index, index);
        let mode = if case % 2 == 0 {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        let data = if case >= 2 {
            DataMode::Hex
        } else {
            DataMode::Binary
        };
        assert_eq!(
            value.encode(mode, data).unwrap(),
            bytes(row[2]),
            "wire {index}/{case}"
        );
        assert_eq!(
            value.signing_digest(None).as_slice(),
            bytes(row[3]),
            "standalone {index}/{case}"
        );
        assert_eq!(
            value.signing_digest(Some(payload)).as_slice(),
            bytes(row[4]),
            "payload {index}/{case}"
        );
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn all_type_strings_match_the_sponge_inputs() {
    let mut types = packet!("types.tsv")
        .map(|row| (u64::from_str_radix(&row[0][2..], 16).unwrap(), row[1]))
        .collect::<std::collections::BTreeMap<_, _>>();
    for schema in USER_SIGNED_SCHEMAS.iter().chain([&SEND_MULTI_SIG]) {
        assert_eq!(types.remove(&schema.wrapper_va), Some(schema.encode_type));
        assert_eq!(
            find_user_signed_schema(schema.action, schema.is_multisig_payload),
            Some(schema)
        );
    }
    assert!(types.is_empty());
    assert!(find_user_signed_schema("SendMultiSig", true).is_none());
}

#[test]
fn send_multi_sig_and_agent_domains() {
    for row in packet!("envelope.tsv") {
        let digest = send_multi_sig_digest(
            std::array::from_fn(|i| 32 - i as u8),
            ChainSelector::from_byte(row[0].parse().unwrap()).unwrap(),
            std::array::from_fn(|i| i as u8),
            NONCE,
        );
        assert_eq!(digest.as_slice(), bytes(row[1]));
    }
    for row in packet!("noop.tsv") {
        let chain = ChainSelector::from_byte(row[0].parse().unwrap()).unwrap();
        let vault = (row[1] == "1").then_some([0x22; 20]);
        let expiry = (row[2] == "1").then_some(999);
        let noop = b"\x81\xa4type\xa4noop";
        assert_eq!(
            connection_id(noop, 42, vault, expiry).as_slice(),
            bytes(row[4])
        );
        assert_eq!(
            signing_digest(chain, noop, 42, vault, expiry).as_slice(),
            bytes(row[5])
        );
    }
}

struct CheckInputs {
    digest: [u8; 32],
    calls: std::cell::Cell<u8>,
    fail: bool,
}

impl action_wire::recover::Secp256k1 for CheckInputs {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        assert_eq!(*r, std::array::from_fn(|i| 31 - i as u8));
        assert_eq!(*s, std::array::from_fn(|i| 63 - i as u8));
        assert_eq!(id, 1);
        assert_eq!(*digest, self.digest);
        self.calls.set(self.calls.get() + 1);
        (!self.fail).then_some([0x31; 64])
    }
}

#[test]
fn dispatch_guard_precedence_and_recovery_arguments() {
    use action_wire::{error_display::ACTION_SUCCESS_TAG, ActionContext};
    let mut signature = std::array::from_fn(|i| i as u8);
    signature[64] = 28;
    let mut seen = std::collections::BTreeSet::new();
    for row in packet!("admission.tsv") {
        let index = row[0].parse().unwrap();
        let action = sample(index, 3);
        let payload = (row[1] == "1").then_some(MultiSigPayload {
            payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
            outer_signer: std::array::from_fn(|i| i as u8 + 41),
        });
        assert!(seen.insert((index, payload.is_some())));
        let vector = packet!("actions.tsv")
            .find(|r| r[0] == row[0] && r[1] == "3")
            .unwrap();
        let digest = bytes(vector[3 + usize::from(payload.is_some())])
            .try_into()
            .unwrap();
        assert_eq!(row.len(), 19);
        for (flags, tag) in row[2..].iter().enumerate() {
            let curve = CheckInputs {
                digest,
                calls: 0.into(),
                fail: flags == 16,
            };
            let context = ActionContext {
                chain: if flags & 1 == 0 {
                    ChainSelector::Mainnet
                } else {
                    ChainSelector::Testnet
                },
                vault_address: (flags & 2 != 0).then_some([0; 20]),
                nonce: NONCE + u64::from(flags & 4 != 0),
                expires_after: (flags & 8 != 0).then_some(0),
            };
            let got = match action.recover_signer(&context, &curve, &signature, payload) {
                Ok(addr) => {
                    assert_eq!(addr, action_wire::keccak256(&[0x31; 64])[12..]);
                    ACTION_SUCCESS_TAG
                }
                Err(error) => error.tag(),
            };
            assert_eq!(
                got,
                u16::from_str_radix(&tag[2..], 16).unwrap(),
                "action {index}, flags {flags}"
            );
            assert_eq!(curve.calls.get(), u8::from(flags == 0 || flags == 16));
        }
    }
    assert_eq!(seen.len(), 40);
}

#[test]
fn replay_full_width_chain_ids_from_wire_to_recovery() {
    use action_wire::ActionContext;
    let vectors =
        include_str!("../../../research/work-items/RE-010-i3912-chain-id-roundtrip/vectors.tsv");
    let ctx = ActionContext {
        chain: ChainSelector::Mainnet,
        nonce: 5,
        vault_address: None,
        expires_after: None,
    };
    let mut signature = std::array::from_fn(|i| i as u8);
    signature[64] = 28;
    let multi = MultiSigPayload {
        payload_multi_sig_user: [1; 20],
        outer_signer: [1; 20],
    };
    let mut seen = std::collections::BTreeSet::new();
    for line in vectors.lines().skip(1) {
        let mut fields = line.split('\t');
        let index: usize = fields.next().unwrap().parse().unwrap();
        let case: usize = fields.next().unwrap().parse().unwrap();
        assert!(case < 8 && seen.insert((index, case)));
        let chain = bytes(fields.next().unwrap());
        let mode = match fields.next().unwrap() {
            "map" => ContainerMode::Map,
            "array" => ContainerMode::Array,
            _ => panic!("unknown container"),
        };
        let data = match fields.next().unwrap() {
            "binary" => DataMode::Binary,
            "hex" => DataMode::Hex,
            _ => panic!("unknown data mode"),
        };
        let wire = bytes(fields.next().unwrap());
        let mut scratch = [0; 2];
        let truncated = &wire[..wire.len() - 1];
        assert!(match data {
            DataMode::Binary => UserSignedAction::decode_binary(truncated),
            DataMode::Hex => UserSignedAction::decode_hex(truncated, &mut scratch),
        }
        .is_none());
        let value = match data {
            DataMode::Binary => UserSignedAction::decode_binary(&wire),
            DataMode::Hex => UserSignedAction::decode_hex(&wire, &mut scratch),
        }
        .unwrap_or_else(|| panic!("decode action {index}, case {case}"));
        assert_eq!(value.action.variant().index, index);
        assert_eq!(value.signature_chain_id_le.as_slice(), chain);
        assert_eq!(value.encode(mode, data).unwrap(), wire);
        for payload in [None, Some(multi)] {
            let curve = CheckInputs {
                digest: bytes(fields.next().unwrap()).try_into().unwrap(),
                calls: 0.into(),
                fail: false,
            };
            let addr = value
                .recover_signer(&ctx, &curve, &signature, payload)
                .unwrap();
            assert_eq!(addr, action_wire::keccak256(&[0x31; 64])[12..]);
            assert_eq!(curve.calls.get(), 1);
        }
        assert_eq!(fields.next(), None);
    }
    assert_eq!(seen.len(), 160);
}

#[test]
fn signed_and_unsigned_representations_are_distinct() {
    let absent = sample(1, 0);
    let mut empty = absent;
    if let UserAction::ApproveAgent {
        ref mut agent_name, ..
    } = empty.action
    {
        *agent_name = Some("");
    }
    assert_eq!(absent.signing_digest(None), empty.signing_digest(None));
    assert_ne!(
        absent.encode(ContainerMode::Map, DataMode::Hex),
        empty.encode(ContainerMode::Map, DataMode::Hex)
    );
    let mut value = sample(75, 3);
    let payload = |a, b| {
        Some(MultiSigPayload {
            payload_multi_sig_user: [a; 20],
            outer_signer: [b; 20],
        })
    };
    let signed = value.signing_digest(payload(1, 2));
    assert_ne!(signed, value.signing_digest(payload(2, 1)));
    assert_ne!(signed, value.signing_digest(None));
    value.signature_chain_id_le.reverse();
    assert_ne!(signed, value.signing_digest(payload(1, 2)));
    assert!(ChainSelector::from_byte(4).is_none());
}

fn l1_context(row: &[&str]) -> action_wire::ActionContext {
    let flags: u8 = row[1].parse().unwrap();
    action_wire::ActionContext {
        chain: ChainSelector::from_byte(row[0].parse().unwrap()).unwrap(),
        nonce: NONCE,
        vault_address: (flags & 2 != 0).then_some([3; 20]),
        expires_after: (flags & 8 != 0).then_some(123),
    }
}

#[test]
fn complete_multisig_hash_inputs_and_recovery() {
    use action_wire::{rmp_signable::connection_id_preimage, user::MultiSigEnvelope};
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
        outer_signer: std::array::from_fn(|i| i as u8 + 41),
    };
    let noop = b"\x81\xa4type\xa4noop";
    let mut signatures = [[0u8; 65]; 3];
    signatures[0][64] = 27;
    signatures[1] = std::array::from_fn(|i| i as u8);
    signatures[1][64] = 128;
    signatures[2][0] = 15;
    signatures[2][32] = 1;
    signatures[2][64] = 255;
    let mut sig = std::array::from_fn(|i| i as u8);
    sig[64] = 28;
    for row in packet!("multisig.tsv") {
        let count: usize = row[2].parse().unwrap();
        let context = l1_context(&row);
        let envelope = MultiSigEnvelope {
            signature_chain_id_le: if count == 0 {
                [0; 32]
            } else {
                std::array::from_fn(|i| i as u8 + 1)
            },
            signatures: &signatures[..count],
            payload,
            msgpack_action: noop,
        };
        let body = envelope.encode_signable().unwrap();
        assert_eq!(
            connection_id_preimage(
                &body,
                context.nonce,
                context.vault_address,
                context.expires_after
            ),
            bytes(row[3])
        );
        let curve = CheckInputs {
            digest: bytes(row[4]).try_into().unwrap(),
            calls: 0.into(),
            fail: false,
        };
        assert!(envelope.recover_signer(&context, &curve, &sig).is_ok());
        assert_eq!(curve.calls.get(), 1);
    }
    for row in packet!("l1-payload.tsv") {
        let context = l1_context(&row);
        let body = payload.encode_l1(noop);
        assert_eq!(
            connection_id_preimage(
                &body,
                context.nonce,
                context.vault_address,
                context.expires_after
            ),
            bytes(row[2])
        );
        let curve = CheckInputs {
            digest: bytes(row[3]).try_into().unwrap(),
            calls: 0.into(),
            fail: false,
        };
        assert!(context.recover_l1_signer(&curve, &body, &sig).is_ok());
        assert_eq!(curve.calls.get(), 1);
    }
}

#[test]
fn evm_data_length_boundaries() {
    for row in packet!("lengths.tsv") {
        let data_mode = if row[0] == "1" {
            DataMode::Hex
        } else {
            DataMode::Binary
        };
        let input = vec![b'a'; row[1].parse().unwrap()];
        let mut value = sample(75, 3);
        if let UserAction::SendToEvmWithData { ref mut data, .. } = value.action {
            *data = &input;
        }
        let wire = value.encode(ContainerMode::Map, data_mode).unwrap();
        assert_eq!(wire.len(), row[2].parse::<usize>().unwrap());
        assert_eq!(action_wire::keccak256(&wire).as_slice(), bytes(row[3]));
        let mut scratch = vec![0; input.len()];
        let decoded = match data_mode {
            DataMode::Binary => UserSignedAction::decode_binary(&wire),
            DataMode::Hex => UserSignedAction::decode_hex(&wire, &mut scratch),
        };
        assert_eq!(decoded, Some(value));
    }
}

#[test]
fn both_signing_tables_and_the_agent_nonce_exception() {
    use action_wire::{
        recover::RecoverError,
        user::{AgentSendAsset, EnvelopeError},
        SigningRoute,
    };
    let mut seen = [false; 92];
    for row in packet!("routes.tsv") {
        let index: usize = row[0].parse().unwrap();
        assert!(!seen[index]);
        seen[index] = true;
        for multi in [false, true] {
            let route = SigningRoute::for_tag(0x86 + index as u64, multi).unwrap();
            assert_eq!(format!("{route:?}"), row[3 + usize::from(multi)]);
        }
    }
    assert!(seen.into_iter().all(|x| x));
    assert_eq!(SigningRoute::for_tag(0x85, true), Some(SigningRoute::Agent));
    assert_eq!(SigningRoute::for_tag(0xe2, false), None);
    let action = AgentSendAsset {
        destination: "A",
        source_dex: "B",
        destination_dex: "C",
        token: "D",
        amount: "E",
        from_sub_account: "F",
        nonce: NONCE,
    };
    let mut sig = std::array::from_fn(|i| i as u8);
    sig[64] = 28;
    for row in packet!("agent-asset.tsv") {
        let mut context = l1_context(&["3", row[1]]);
        if row[1] == "4" {
            context.nonce += 1;
        }
        let payload = (row[0] == "1").then_some(MultiSigPayload {
            payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
            outer_signer: std::array::from_fn(|i| i as u8 + 41),
        });
        assert_eq!(action.encode().unwrap(), bytes(row[3]));
        let digest = if row[4] == "-" {
            [0; 32]
        } else {
            bytes(row[4]).try_into().unwrap()
        };
        let curve = CheckInputs {
            digest,
            calls: 0.into(),
            fail: row[1] == "16",
        };
        let result = action.recover_signer(&context, &curve, &sig, payload);
        match row[2] {
            "0x60" => assert_eq!(result, Err(EnvelopeError::NonceMismatch)),
            "0x7e" => assert_eq!(
                result,
                Err(EnvelopeError::Recovery(RecoverError::CurveFailure))
            ),
            "0x1a2" => assert!(result.is_ok()),
            _ => panic!("unexpected output"),
        }
        assert_eq!(curve.calls.get(), u8::from(row[4] != "-"));
    }
}

#[test]
fn named_maps_cover_all_recovery_routes() {
    use action_wire::{user::NamedAction, variants::variant_by_tag, ActionContext};
    let mut seen = [0; 92];
    let mut signature = std::array::from_fn(|i| i as u8);
    signature[64] = 28;
    for line in
        include_str!("../../../research/work-items/RE-005-node115-action-named-wire/named.tsv")
            .lines()
            .skip(1)
    {
        let c: Vec<_> = line.split('\t').collect();
        let index: usize = c[0].parse().unwrap();
        let tag = u64::from_str_radix(&c[1][2..], 16).unwrap();
        let case: usize = c[2].parse().unwrap();
        let flags: u8 = c[3].parse().unwrap();
        let wire = bytes(c[4]);
        let parsed =
            NamedAction::parse(&wire).unwrap_or_else(|| panic!("index {index} case {case}"));
        assert_eq!(parsed.variant().index, index);
        assert_eq!(Some(parsed.variant()), variant_by_tag(tag));
        let context = ActionContext {
            chain: ChainSelector::from_byte((case % 4) as u8).unwrap(),
            nonce: NONCE,
            vault_address: (flags & 2 != 0).then_some([3; 20]),
            expires_after: (flags & 8 != 0).then_some(123),
        };
        if let Some(user) = parsed.user_signed() {
            assert_eq!(user, sample(index, case));
        }
        for multi in [false, true] {
            let payload = multi.then(|| MultiSigPayload {
                payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
                outer_signer: std::array::from_fn(|i| i as u8 + 41),
            });
            let curve = CheckInputs {
                digest: bytes(c[5 + usize::from(multi)]).try_into().unwrap(),
                calls: std::cell::Cell::new(0),
                fail: false,
            };
            parsed
                .recover_signer(&context, &curve, &signature, payload)
                .unwrap();
            assert_eq!(curve.calls.get(), 1);
            seen[index] += 1;
        }
        for end in [0, 1, wire.len() / 2, wire.len() - 1] {
            assert!(NamedAction::parse(&wire[..end]).is_none());
        }
        let mut trailing = wire;
        trailing.push(0xc0);
        assert!(NamedAction::parse(&trailing).is_none());
    }
    assert!(seen.iter().all(|&n| n == 4 || n == 10));
    assert_eq!(seen.iter().sum::<usize>(), 488);
}

#[test]
fn bounded_named_actions_reject_corrupt_fields_and_pass_context_guards() {
    use action_wire::{
        user::{NamedAction, UserSigningError},
        ActionContext,
    };
    for invalid in [
        b"\x81\xa4type\xa4NOOP".as_slice(),
        b"\x82\xa4type\xa4noop\xa4type\xa4noop",
        b"\x82\xa4type\xaescheduleCancel\xa1a\xdd\xff\xff\xff\xff",
        b"\x82\xa4type\xaescheduleCancel\xa1a\xdb\xff\xff\xff\xff",
        b"\x82\xa4type\xaescheduleCancel\xa1a\xc1",
        b"\x82\xa4type\xaescheduleCancel\xa1a\xa1\xff",
        b"\x81\xa4type\xa8multiSig",
        b"\x82\xa4type\xa4noop\xa1x\x00",
    ] {
        assert!(NamedAction::parse(invalid).is_none());
    }
    let mut deep = b"\x82\xa4type\xaescheduleCancel\xa1x".to_vec();
    deep.extend([0x91; 65]);
    deep.push(0);
    assert!(NamedAction::parse(&deep).is_none());

    let mut context = ActionContext {
        chain: ChainSelector::Local,
        nonce: NONCE + 1,
        vault_address: Some([0; 20]),
        expires_after: Some(1),
    };
    let user = sample(75, 3);
    let wire = user.encode(ContainerMode::Map, DataMode::Binary).unwrap();
    let action = NamedAction::parse(&wire).unwrap();
    assert_eq!(
        action.signing_digest(&context, None),
        Err(UserSigningError::ChainMismatch)
    );
    context.chain = user.chain;
    assert_eq!(
        action.signing_digest(&context, None),
        Err(UserSigningError::Vault)
    );
    context.vault_address = None;
    assert_eq!(
        action.signing_digest(&context, None),
        Err(UserSigningError::NonceMismatch)
    );
    context.nonce = NONCE;
    assert_eq!(
        action.signing_digest(&context, None),
        Err(UserSigningError::Expiry)
    );
    let mut wrong = wire;
    wrong[1] = 0xa3;
    assert!(NamedAction::parse(&wrong).is_none());
    let hex = user.encode(ContainerMode::Map, DataMode::Hex).unwrap();
    assert!(NamedAction::parse(&hex).is_none());
    let agent = bytes(packet!("agent-asset.tsv").next().unwrap()[3]);
    let agent = NamedAction::parse(&agent).unwrap();
    context.nonce = 0;
    assert_eq!(
        agent.signing_digest(&context, None),
        Err(UserSigningError::NonceMismatch)
    );
    assert!(agent
        .signing_digest(
            &context,
            Some(MultiSigPayload {
                payload_multi_sig_user: [1; 20],
                outer_signer: [2; 20]
            })
        )
        .is_ok());
}

#[test]
fn vote_global_primary_and_nested_selectors_match_signing_bodies() {
    use action_wire::{
        user::{NamedAction, VoteGlobalSelector},
        ActionContext,
    };
    let context = ActionContext {
        chain: ChainSelector::Mainnet,
        nonce: NONCE,
        vault_address: None,
        expires_after: None,
    };
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
        outer_signer: std::array::from_fn(|i| i as u8 + 41),
    };
    let mut seen = [false; 134];
    let mut primary = [false; 114];
    let mut nested = [false; 18];
    for line in
        include_str!("../../../research/work-items/RE-005-node115-action-named-wire/votes.tsv")
            .lines()
            .skip(1)
    {
        let c: Vec<_> = line.split('\t').collect();
        let word: u64 = c[0].parse().unwrap();
        assert!(!seen[word as usize]);
        seen[word as usize] = true;
        let wire = bytes(c[5]);
        let action = NamedAction::parse(&wire).unwrap();
        let sel = action.vote_global().unwrap();
        assert_eq!(Some(sel), VoteGlobalSelector::from_native_word(word));
        assert_eq!(sel.index(), c[1].parse::<u8>().unwrap());
        assert_eq!(sel.child(), c[3].parse::<u8>().ok());
        assert_eq!(sel.names(), (c[2], (c[4] != "-").then_some(c[4])));
        primary[sel.index() as usize] = true;
        if let Some(child) = sel.child() {
            nested[child as usize] = true;
        }
        assert_eq!(
            action.signing_digest(&context, None).unwrap().as_slice(),
            bytes(c[6])
        );
        assert_eq!(
            action
                .signing_digest(&context, Some(payload))
                .unwrap()
                .as_slice(),
            bytes(c[7])
        );
    }
    assert_eq!(seen, std::array::from_fn(|i| i != 97));
    assert!(primary.into_iter().all(|v| v));
    assert!(nested.into_iter().all(|v| v));
    for word in [97, 134, 154, u64::MAX] {
        assert_eq!(VoteGlobalSelector::from_native_word(word), None);
    }
    for wire in [
        b"\x82\xa4type\xb0VoteGlobalAction\xa2DD\x81\xa1!\x00".as_slice(),
        b"\x82\xa4type\xb0VoteGlobalAction\xa2DD\x80",
        b"\x82\xa4type\xb0VoteGlobalAction\xa1!\x00",
    ] {
        assert!(NamedAction::parse(wire).is_none());
    }
}

#[test]
fn typed_readers_cover_both_containers_and_data_encodings() {
    use action_wire::user::NamedAction;
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
        outer_signer: std::array::from_fn(|i| i as u8 + 41),
    };
    let mut ids = [[0; 32]; 5];
    ids[1][0] = 15;
    ids[2][0] = 16;
    ids[3][1] = 1;
    ids[4] = [255; 32];
    let mut seen = std::collections::BTreeSet::new();
    for line in
        include_str!("../../../research/work-items/RE-005-node115-action-user-wire/forms.tsv")
            .lines()
            .skip(1)
    {
        let row: Vec<_> = line.split('\t').collect();
        let index: usize = row[0].parse().unwrap();
        let case: usize = row[1].parse().unwrap();
        assert!(seen.insert((index, case)));
        for (i, encoded) in row[2..6].iter().enumerate() {
            let wire = bytes(encoded);
            let mut scratch = [0xab; 8];
            let action = if i % 2 == 0 {
                UserSignedAction::decode_binary(&wire)
            } else {
                UserSignedAction::decode_hex(&wire, &mut scratch)
            }
            .unwrap_or_else(|| panic!("invalid representation {index}/{case}/{i}"));
            assert_eq!(action.action.variant().index, index);
            assert_eq!(action.chain, sample(index, case).chain);
            assert_eq!(action.signature_chain_id_le, ids[case]);
            assert_eq!(
                action.action.nonce(),
                [127, 128, 256, 65536, u64::MAX][case]
            );
            assert_eq!(action.signing_digest(None).as_slice(), bytes(row[6]));
            assert_eq!(
                action.signing_digest(Some(payload)).as_slice(),
                bytes(row[7])
            );
            if i == 2 || (i == 3 && index != 75) {
                assert_eq!(
                    NamedAction::parse(&wire).unwrap().user_signed(),
                    Some(action)
                );
            } else {
                assert!(NamedAction::parse(&wire).is_none());
            }
            for cut in 0..wire.len() {
                let short = &wire[..cut];
                assert!(if i % 2 == 0 {
                    UserSignedAction::decode_binary(short)
                } else {
                    UserSignedAction::decode_hex(short, &mut scratch)
                }
                .is_none());
            }
            let mut corrupt = wire;
            corrupt[0] -= 1;
            assert!(UserSignedAction::decode_binary(&corrupt).is_none());
            assert!(UserSignedAction::decode_hex(&corrupt, &mut scratch).is_none());
            corrupt[0] += 1;
            corrupt.push(0xc0);
            assert!(UserSignedAction::decode_binary(&corrupt).is_none());
            assert!(UserSignedAction::decode_hex(&corrupt, &mut scratch).is_none());
        }
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn typed_readers_check_scratch_capacity_digits_and_minimal_widths() {
    let user = sample(75, 3);
    for mode in [ContainerMode::Array, ContainerMode::Map] {
        let bin = user.encode(mode, DataMode::Binary).unwrap();
        let text = user.encode(mode, DataMode::Hex).unwrap();
        assert!(UserSignedAction::decode_binary(&text).is_none());
        assert!(UserSignedAction::decode_hex(&bin, &mut [0; 5]).is_none());
        assert!(UserSignedAction::decode_hex(&text, &mut [0; 4]).is_none());
        assert_eq!(UserSignedAction::decode_hex(&text, &mut [0; 5]), Some(user));
        let pos = text.windows(12).position(|s| s == b"0x0001ff8042").unwrap();
        for bad in [b'F', b'g', b'/', 0xff] {
            let mut wire = text.clone();
            wire[pos + 6] = bad;
            assert!(UserSignedAction::decode_hex(&wire, &mut [0; 5]).is_none());
        }
        let mut odd = text;
        odd[pos - 1] -= 1;
        odd.remove(pos + 11);
        assert!(UserSignedAction::decode_hex(&odd, &mut [0; 5]).is_none());
        let mut nonminimal = bin;
        let pos = nonminimal
            .windows(7)
            .position(|s| s == [0xc4, 5, 0, 1, 255, 128, 66])
            .unwrap();
        nonminimal.splice(pos..=pos, [0xc5, 0]);
        assert!(UserSignedAction::decode_binary(&nonminimal).is_none());
    }
    assert!(UserSignedAction::decode_binary(b"\x81\xa4type\xa4noop").is_none());
    assert!(UserSignedAction::decode_binary(b"\x91\xa4noop").is_none());
}
