//! Synthetic #115 records at the action serializers and signature recovery calls.
use action_wire::{
    eip712::ChainSelector,
    user::{nested::*, ContainerMode, DataMode, MultiSigPayload, NamedAction, SignedAction},
    ActionContext,
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-005-node115-outcome-wire/records.tsv");
const CONTEXT: ActionContext = ActionContext {
    chain: ChainSelector::Mainnet,
    nonce: 0x0123456789abcdef,
    vault_address: None,
    expires_after: None,
};
const COUNTS: [usize; 8] = [0, 1, 2, 3, 7, 11, 15, 16];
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

use outcome::{
    KeywordHint, OutcomeOperation as Op, SubDeployerPermission, TemplateRole,
    ValidatorL1Vote as Vote,
};

fn compare<'a>(action: &NestedAction<'a>, r: &[&str], compact: &[u8], named: &[u8]) {
    assert_eq!(NestedAction::decode(named).as_ref(), Some(action));
    let payload = MultiSigPayload {
        payload_multi_sig_user: block(21),
        outer_signer: block(41),
    };
    let map = NamedAction::parse(named).unwrap();
    assert_eq!(NamedAction::parse(compact).is_some(), compact == named);
    for (i, extra) in [None, Some(payload)].into_iter().enumerate() {
        let expected = bytes(r[2 + i]);
        assert_eq!(
            map.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
            expected
        );
        assert_eq!(
            action.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
            expected
        );
    }
    for (mode, wire) in [(ContainerMode::Array, compact), (ContainerMode::Map, named)] {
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
        let mut corrupt = wire.to_vec();
        corrupt[0] -= 1;
        assert!(NestedAction::decode(&corrupt).is_none());
        corrupt[0] += 1;
        corrupt.push(0xc0);
        assert!(NestedAction::decode(&corrupt).is_none());
    }
}

fn check_op(op: &Op<'_>, selector: i32, case: usize, value: u64) {
    let n = COUNTS[case];
    let text = |label: &str| {
        if case == 0 {
            String::new()
        } else {
            format!("{label}π{case}")
        }
    };
    match (selector, op) {
        (0, Op::RegisterTokensAndStandaloneOutcome(a)) => {
            assert_eq!(a.quote_token, value);
            assert_eq!(a.name_and_description.0, text("name"));
            assert_eq!(a.side_names.1, text("no"));
        }
        (1, Op::RegisterTokensAndQuestion(a)) => {
            assert_eq!(a.quote_token, value);
            assert_eq!(a.named_outcomes.len(), n);
            for (i, pair) in a.named_outcomes.iter().enumerate() {
                assert_eq!(pair.0, text(&format!("name{i}")));
            }
        }
        (2, Op::SettleOutcome(a)) => {
            assert_eq!(a.outcome, value);
            assert_eq!(a.details, text("details"));
            assert_eq!(a.settle_fraction, text("fraction"));
        }
        (3, Op::SettleQuestion2(a)) => {
            assert_eq!(a.question, value);
            assert_eq!(a.outcome_settlements.len(), n.min(11));
            for (i, item) in a.outcome_settlements.iter().enumerate() {
                assert_eq!(item.outcome, VALUES[i]);
            }
        }
        (4, Op::ChangeOutcomeDescription(a)) => assert_eq!(a.outcome, value),
        (5, Op::RegisterAndAssociateNamedOutcome(a)) => {
            assert_eq!((a.question, a.args.quote_token), (VALUES[11 - case], value))
        }
        (6, Op::ChangeQuestionDescription(a)) => assert_eq!(a.question, value),
        (7, Op::RegisterTemplate(a)) => {
            assert_eq!(a.keyword_to_hint.len(), n);
            let hints = [
                KeywordHint::DateTime,
                KeywordHint::Date,
                KeywordHint::String,
                KeywordHint::ShortString,
                KeywordHint::HlPerp,
                KeywordHint::UInt,
                KeywordHint::UDecimal,
            ];
            for (i, (key, hint)) in a.keyword_to_hint.iter().enumerate() {
                assert_eq!(*key, text(&format!("kw{i}")));
                assert_eq!(*hint, hints[i % 7]);
            }
            match (case % 3, a.role) {
                (0, TemplateRole::StandaloneOutcome { side_names }) => {
                    assert_eq!(side_names.0, text("yes"))
                }
                (1, TemplateRole::Question) => (),
                (2, TemplateRole::QuestionOutcome { parent }) => assert_eq!(parent, text("id0")),
                _ => panic!("role"),
            }
        }
        (8, Op::RegisterTemplateGroup(a)) => {
            assert_eq!(a.question_template.role, TemplateRole::Question);
            assert_eq!(a.named_outcome_templates.len(), n);
            for (i, t) in a.named_outcome_templates.iter().enumerate() {
                assert_eq!(t.id, text(&format!("id{}", i + 1)));
                assert_eq!(t.keyword_to_hint.len(), i % 3);
                assert_eq!(
                    t.role,
                    TemplateRole::QuestionOutcome {
                        parent: &text("id0")
                    }
                );
            }
        }
        (9, Op::RegisterStandaloneOutcomeFromTemplate(a)) => {
            assert_eq!(a.deployer_fee_scale, text("fee"));
            assert_eq!(a.keyword_to_value.len(), n);
            for (i, (k, v)) in a.keyword_to_value.iter().enumerate() {
                assert_eq!(*k, text(&format!("kw{i}")));
                assert_eq!(*v, text(&format!("val{i}")));
            }
        }
        (10, Op::RegisterQuestionFromTemplate(a)) => {
            assert_eq!(a.question_template_instance.keyword_to_value.len(), n);
            assert_eq!(a.named_outcome_template_instances.len(), n);
            for (i, item) in a.named_outcome_template_instances.iter().enumerate() {
                assert_eq!(item.keyword_to_value.len(), i % 3);
            }
        }
        (11, Op::RegisterAndAssociateNamedOutcomeFromTemplate(a)) => {
            assert_eq!(a.question, value);
            assert_eq!(a.named_outcome_template_instance.keyword_to_value.len(), n);
        }
        (12, Op::SetSubDeployers(v)) => {
            use SubDeployerPermission::*;
            let permissions = [
                RegisterAndAssociateNamedOutcomeFromTemplate,
                RegisterQuestionFromTemplate,
                RegisterStandaloneOutcomeFromTemplate,
                SettleOutcome,
                SettleQuestion,
            ];
            assert_eq!(v.len(), n);
            for (i, item) in v.iter().enumerate() {
                assert_eq!(item.user, [i as u8 + 1; 20]);
                assert_eq!(item.variant, permissions[i % 5]);
                assert_eq!(item.allowed, i % 2 == 1);
            }
        }
        _ => panic!("wrong operation {selector} {op:?}"),
    }
}

#[test]
fn outcome_operations_match_deploy_and_vote_signing_paths() {
    let mut seen = std::collections::BTreeSet::new();
    let mut paired = std::collections::BTreeMap::new();
    for line in CASES.lines().skip(1) {
        let r: Vec<_> = line.split('\t').collect();
        let index: usize = r[0].parse().unwrap();
        let vote: i32 = r[1].parse().unwrap();
        let selector: i32 = r[2].parse().unwrap();
        let case: usize = r[3].parse().unwrap();
        assert!(seen.insert((index, vote, selector, case)));
        let compact = bytes(r[4]);
        let named = bytes(r[5]);
        let action =
            NestedAction::decode(&compact).unwrap_or_else(|| panic!("compact {:?}", &r[..4]));
        assert_eq!(action.variant().index, index);
        let val = VALUES[[0, 1, 3, 5, 7, 9, 10, 11][case]];
        let flag = case % 2 == 1;
        let text = |label: &str| {
            if case == 0 {
                String::new()
            } else {
                format!("{label}π{case}")
            }
        };
        match (&action, vote) {
            (NestedAction::ValidatorL1Vote(v), _) => match (vote, v) {
                (0, Vote::D(s)) => assert_eq!(*s, text("D")),
                (1, Vote::Q(a, b)) => assert_eq!((*a, *b), (block(case), flag)),
                (2, Vote::C(s, a)) => assert_eq!((*s, *a), (text("C").as_str(), block(case))),
                (3, Vote::P(s, b)) => assert_eq!((*s, *b), (text("P").as_str(), flag)),
                (4, Vote::G(s, b)) => assert_eq!((*s, *b), (text("G").as_str(), flag)),
                (5, Vote::O(op)) => {
                    check_op(op, selector, case, val);
                    paired.insert((selector, case), compact.clone());
                }
                (6, Vote::E(e)) => {
                    assert_eq!(e.token, val);
                    assert_eq!(e.technical_staker, block(case));
                    assert_eq!(e.treasury_staker, block(case + 20));
                    assert_eq!(e.treasury_evm_address, block(case + 40));
                    assert_eq!(e.evm_rebalance_contract, block(case + 60));
                }
                _ => panic!("vote {vote}"),
            },
            (NestedAction::OutcomeDeploy { venue, operation }, -1) => {
                assert_eq!(*venue, text("venue"));
                let vote_wire = paired.remove(&(selector, case)).unwrap();
                assert_eq!(
                    NestedAction::decode(&vote_wire),
                    Some(NestedAction::ValidatorL1Vote(Vote::O(operation.clone())))
                );
                check_op(operation, selector, case, val);
            }
            _ => panic!("index {index}"),
        }
        compare(&action, &r[4..], &compact, &named);
    }
    assert_eq!(seen.len(), 256);
    assert!(paired.is_empty());
}

#[test]
fn rejects_wrong_hints_roles_permissions_and_container_keys() {
    for (old, bad) in [
        ("dateTime", "DateTime"),
        ("questionOutcome", "questionoutcome"),
        ("settleQuestion", "settlequestion"),
        ("treasuryStaker", "treasurySTaker"),
        ("sideNames", "sideNameS"),
    ] {
        let mut input = CASES
            .lines()
            .skip(1)
            .map(|l| bytes(l.split('\t').nth(5).unwrap()))
            .find(|b| b.windows(old.len()).any(|v| v == old.as_bytes()))
            .unwrap();
        let pos = input
            .windows(old.len())
            .position(|v| v == old.as_bytes())
            .unwrap();
        input[pos..pos + old.len()].copy_from_slice(bad.as_bytes());
        assert!(NamedAction::parse(&input).is_none());
        assert!(NestedAction::decode(&input).is_none());
    }
}
const PERP: &str =
    include_str!("../../../research/work-items/RE-005-node115-perp-wire/records.tsv");

#[test]
fn perp_deploy_matches_all_selectors_and_star_operations() {
    use perp::{MarginMode, Permission, PerpDeploy as D, ProxyAction as P, StarOperation};
    let mut seen = std::collections::BTreeSet::new();
    let mut permissions = std::collections::BTreeSet::new();
    for line in PERP.lines().skip(1) {
        let r: Vec<_> = line.split('\t').collect();
        let j: usize = r[1].parse().unwrap();
        let star: i32 = r[2].parse().unwrap();
        let case: usize = r[3].parse().unwrap();
        assert!(seen.insert((j, star, case)));
        let compact = bytes(r[4]);
        let named = bytes(r[5]);
        let action =
            NestedAction::decode(&compact).unwrap_or_else(|| panic!("compact {:?}", &r[..4]));
        let NestedAction::PerpDeploy(op) = &action else {
            panic!()
        };
        let n = [0, 1, 2, 3, 4, 5, 15, 16][case];
        let val = VALUES[[0, 1, 3, 5, 7, 9, 10, 11][case]];
        let flag = case % 2 == 1;
        let text = |label: &str| {
            if case == 0 {
                String::new()
            } else {
                format!("{label}π{case}")
            }
        };
        let mode = |i: usize| {
            [
                MarginMode::Normal,
                MarginMode::NoCross,
                MarginMode::StrictIsolated,
            ][i % 3]
        };
        let schema = perp::DexSchema {
            full_name: &text("full"),
            collateral_token: val,
            oracle_updater: flag.then_some(block(case)),
            is_star: case & 2 != 0,
        };
        let optional = (!matches!(case, 0 | 5)).then_some(schema);
        match (j, op) {
            (0, D::RegisterAsset(v)) => {
                assert_eq!(v.max_gas, flag.then_some(VALUES[11 - case]));
                assert_eq!(v.schema, optional);
                assert_eq!(v.asset_request.only_isolated, flag);
                assert_eq!(v.asset_request.margin_table_id, val as u32);
                assert_eq!(v.asset_request.sz_decimals, 255 - case as u8);
                assert_eq!(v.asset_request.coin, text("coin"));
            }
            (1, D::RegisterAsset2(v)) => {
                assert_eq!(v.max_gas, flag.then_some(VALUES[11 - case]));
                assert_eq!(v.schema, optional);
                assert_eq!(v.asset_request.margin_mode, mode(case));
                assert_eq!(v.asset_request.oracle_px, text("oracle"));
            }
            (2, D::SetOracle(v)) => {
                assert_eq!(v.dex, text("dex"));
                assert_eq!(
                    (
                        v.oracle_pxs.len(),
                        v.mark_pxs.len(),
                        v.external_perp_pxs.len()
                    ),
                    (n, n, n)
                );
                for i in 0..n {
                    assert_eq!(v.oracle_pxs[i].0, text(&format!("oracle{i}")));
                    assert_eq!(v.external_perp_pxs[i].0, text(&format!("external{i}")));
                    assert_eq!(v.mark_pxs[i].len(), i % 3);
                    for (k, p) in v.mark_pxs[i].iter().enumerate() {
                        assert_eq!(p.0, text(&format!("mark{i}-{k}")));
                    }
                }
            }
            (3, D::HaltTrading(v)) => assert_eq!(v.is_halted, flag),
            (4, D::InsertMarginTable(v)) => {
                assert_eq!(v.margin_table.margin_tiers.len(), n);
                for (i, t) in v.margin_table.margin_tiers.iter().enumerate() {
                    assert_eq!(
                        (t.lower_bound, t.max_leverage),
                        (VALUES[i % 12], 255 - i as u8)
                    );
                }
            }
            (5, D::SetFeeRecipient(v)) => assert_eq!(v.fee_recipient, block(case)),
            (6, D::SetMarginTableIds(v)) => {
                assert_eq!(v.len(), n);
                for (i, (_, id)) in v.iter().enumerate() {
                    assert_eq!(*id, VALUES[i % 12] as u32);
                }
            }
            (7, D::SetOpenInterestCaps(v)) => {
                assert_eq!(v.len(), n);
                for (i, (_, cap)) in v.iter().enumerate() {
                    assert_eq!(*cap, (i % 2 == 1).then_some(VALUES[i % 12]));
                }
            }
            (8, D::SetFundingMultipliers(v))
            | (9, D::SetFundingInterestRates(v))
            | (10, D::SetFundingClamps(v)) => {
                assert_eq!(v.len(), n);
                for (i, (k, p)) in v.iter().enumerate() {
                    assert_eq!(*k, text(&format!("coin{i}")));
                    assert_eq!(*p, text(&format!("price{i}")));
                }
            }
            (11, D::SetSubDeployers(v)) => {
                assert_eq!(v.sub_deployers.len(), if case == 7 { 23 } else { n });
                for (i, sub) in v.sub_deployers.iter().enumerate() {
                    assert_eq!(matches!(sub.variant, Permission::Hip3Star(_)), i < 8);
                    assert_eq!(sub.user, [i as u8 + 1; 20]);
                    assert_eq!(sub.allowed, i % 2 == 1);
                    permissions.insert(format!("{:?}", sub.variant));
                }
            }
            (12, D::SetMarginModes(v)) => {
                assert_eq!(v.len(), n);
                for (i, (_, m)) in v.iter().enumerate() {
                    assert_eq!(*m, mode(i));
                }
            }
            (13, D::SetDeployerFees(v)) => {
                assert_eq!(v.len(), n);
                for (i, (k, f)) in v.iter().enumerate() {
                    assert_eq!(*k, text(&format!("coin{i}")));
                    assert_eq!(f.scale, text(&format!("scale{i}")));
                    assert_eq!(f.growth_mode, i % 2 == 1);
                }
            }
            (14, D::DisableDex(s)) => assert_eq!(*s, text("dex")),
            (15, D::SetPerpAnnotation(v)) => {
                assert_eq!(v.display_name, (!flag).then_some(text("display").as_str()));
                assert_eq!(v.keywords.len(), n);
            }
            (16, D::MigrateDexQuoteToken(v)) => assert_eq!(v.schema, schema),
            (17, D::Star(v)) => match &v.operation {
                StarOperation::SetOracle { oracle_pxs } => {
                    assert_eq!(star, 7);
                    assert_eq!(oracle_pxs.len(), n);
                }
                StarOperation::Proxy { user, action } => {
                    assert_eq!(*user, block(case));
                    match (star, action) {
                        (0, P::ModifyApproval(b))
                        | (1, P::ModifyBackstopLiquidatorApproval(b))
                        | (2, P::SetReduceOnly(b)) => assert_eq!(*b, flag),
                        (3, P::Cancel { cancels, f }) => {
                            assert_eq!(*f, flag);
                            assert_eq!(cancels.len(), [0, 1, 2, 1, 2, 1, 15, 16][case]);
                        }
                        (4, P::CancelAll { assets }) => {
                            assert_eq!(assets.as_ref().map(Vec::len), (case != 1).then_some(n))
                        }
                        (
                            5,
                            P::Order {
                                orders, builder, ..
                            },
                        ) => {
                            assert_eq!(orders.len(), [0, 1, 2, 1, 2, 1, 15, 16][case]);
                            assert_eq!(builder.is_some(), !matches!(case, 0 | 3));
                        }
                        (
                            6,
                            P::SendAsset {
                                destination,
                                amount,
                            },
                        ) => {
                            assert_eq!(*destination, block(case + 20));
                            assert_eq!(*amount, text("amount"));
                        }
                        _ => panic!("star {star}"),
                    }
                }
            },
            _ => panic!("operation {j}"),
        }
        compare(&action, &r[4..], &compact, &named);
    }
    assert_eq!(seen.len(), 200);
    assert_eq!(permissions.len(), 23);
}

#[test]
fn invalid_perp_modes_permissions_and_nested_count_fail() {
    for (old, bad) in [
        ("noCross", "NoCross"),
        ("hip3Star", "hip3star"),
        ("modifyApproval", "modifyApprovaL"),
        ("proxy", "Proxy"),
        ("growthMode", "growthmode"),
    ] {
        let mut data = PERP
            .lines()
            .skip(1)
            .map(|l| bytes(l.split('\t').nth(5).unwrap()))
            .find(|b| b.windows(old.len()).any(|v| v == old.as_bytes()))
            .unwrap();
        let pos = data
            .windows(old.len())
            .position(|v| v == old.as_bytes())
            .unwrap();
        data[pos..pos + old.len()].copy_from_slice(bad.as_bytes());
        assert!(NamedAction::parse(&data).is_none());
        assert!(NestedAction::decode(&data).is_none());
    }
    let mut compact = bytes(
        PERP.lines()
            .find(|l| l.starts_with("68\t13\t-1\t0\t"))
            .unwrap()
            .split('\t')
            .nth(4)
            .unwrap(),
    );
    assert_eq!(compact.pop(), Some(0x90));
    compact.extend([0xdd, 255, 255, 255, 255]);
    assert!(NestedAction::decode(&compact).is_none());
}
