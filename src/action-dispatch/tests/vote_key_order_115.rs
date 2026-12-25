//! RE-010 #3924. The l1 vote tracker key order 0x452b0a0 against the interpreted node #115 function.
//!
//! Reads `research/work-items/RE-010-node115-vote-key-order/{votes,pairs}.tsv`. Each pair row was derived by
//! interpreting node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in
//! `tools/x86_115.py`: 0x452b0a0 (with 0x458b180 and 0x4505080) on the two in-memory votes, giving `a.cmp(b)`.
//! `l1_vote::VoteKey`'s derived order must reproduce every interpreted row. Rows marked `unmodelled` reached a
//! compare that is not interpreted (L1Map, settlement set, template) and are only counted.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{
        InstanceKey, OutcomeArgsKey, OutcomeKey, PricedInstanceKey, SettlementKey, SubDeployerKey, TemplateKey,
        TemplateRole, VoteKey, VoteText,
    },
};
use std::cmp::Ordering;
use std::collections::BTreeMap;

const VOTES: &str = include_str!("../../../research/work-items/RE-010-node115-vote-key-order/votes.tsv");
const PAIRS: &str = include_str!("../../../research/work-items/RE-010-node115-vote-key-order/pairs.tsv");

fn address(spec: &str) -> Address {
    match spec {
        "a0" => [0; 20],
        "a1" => std::array::from_fn(|i| (i == 19) as u8),
        "a2" => std::array::from_fn(|i| (i == 0) as u8),
        "a3" => [0xff; 20],
        _ => panic!("address {spec}"),
    }
}

fn text(spec: &str) -> VoteText {
    if spec == "-" {
        return vec![];
    }
    (0..spec.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&spec[i..i + 2], 16).unwrap())
        .collect()
}

fn flag(spec: &str) -> bool {
    match spec {
        "0" => false,
        "1" => true,
        _ => panic!("flag {spec}"),
    }
}

fn number(spec: &str) -> u64 {
    spec.parse().unwrap()
}

fn items(spec: &str) -> Vec<&str> {
    if spec == "[]" {
        vec![]
    } else {
        spec.split(',').collect()
    }
}

fn args(f: &[&str]) -> OutcomeArgsKey {
    OutcomeArgsKey {
        quote_token: number(f[0]),
        name_and_description: (text(f[1]), text(f[2])),
        side_names: (text(f[3]), text(f[4])),
    }
}

/// The interpreted votes hold templates that differ in the id only.
fn template(id: &str) -> TemplateKey {
    TemplateKey {
        id: text(id),
        role: TemplateRole::Question,
        name_and_description: (vec![], vec![]),
        keyword_to_hint: vec![],
    }
}

/// verify.py's vote spec. Fields that the binary compares through a function that is not interpreted are left
/// empty (as the interpreted votes hold them: empty set, empty map, no templates).
fn key(spec: &str) -> VoteKey {
    let f: Vec<&str> = spec.split(' ').collect();
    match f[0] {
        "D" => VoteKey::D(text(f[1])),
        "Q" => VoteKey::Q(address(f[1]), flag(f[2])),
        "C" => VoteKey::C(text(f[1]), address(f[2])),
        "P" => VoteKey::P(text(f[1]), flag(f[2])),
        "G" => VoteKey::G(text(f[1]), flag(f[2])),
        "E" => VoteKey::E {
            token: number(f[1]),
            technical_staker: address(f[2]),
            treasury_staker: address(f[3]),
            treasury_evm_address: address(f[4]),
            evm_rebalance_contract: address(f[5]),
        },
        kind => VoteKey::O(match kind {
            "O0" => OutcomeKey::RegisterTokensAndStandaloneOutcome(args(&f[1..6])),
            "O1" => OutcomeKey::RegisterTokensAndQuestion {
                quote_token: number(f[1]),
                question_name_and_description: (text(f[2]), text(f[3])),
                fallback_name_and_description: (text(f[4]), text(f[5])),
                named_outcomes: items(f[6])
                    .into_iter()
                    .map(|p| {
                        let (a, b) = p.split_once('/').unwrap();
                        (text(a), text(b))
                    })
                    .collect(),
            },
            "O2" => OutcomeKey::SettleOutcome(SettlementKey {
                outcome: number(f[1]),
                settle_fraction: text(f[2]),
                details: text(f[3]),
                name_and_description: (text(f[4]), text(f[5])),
                side_names: (text(f[6]), text(f[7])),
            }),
            "O3" => OutcomeKey::SettleQuestion2 {
                question: number(f[1]),
                outcome_settlements: vec![],
                name_and_description: (text(f[2]), text(f[3])),
            },
            "O4" => OutcomeKey::ChangeOutcomeDescription { outcome: number(f[1]), description: text(f[2]) },
            "O5" => OutcomeKey::RegisterAndAssociateNamedOutcome { question: number(f[1]), args: args(&f[2..7]) },
            "O6" => OutcomeKey::ChangeQuestionDescription { question: number(f[1]), description: text(f[2]) },
            "O7" => OutcomeKey::RegisterTemplate(template(f[1])),
            "O8" => OutcomeKey::RegisterTemplateGroup {
                question_template: template(f[1]),
                named_outcome_templates: vec![],
            },
            "O9" => OutcomeKey::RegisterStandaloneOutcomeFromTemplate(PricedInstanceKey {
                id: text(f[1]),
                keyword_to_value: vec![],
                deployer_fee_scale: text(f[2]),
            }),
            "O10" => OutcomeKey::RegisterQuestionFromTemplate {
                question_template_instance: PricedInstanceKey {
                    id: text(f[1]),
                    keyword_to_value: vec![],
                    deployer_fee_scale: text(f[2]),
                },
                named_outcome_template_instances: vec![],
            },
            "O11" => OutcomeKey::RegisterAndAssociateNamedOutcomeFromTemplate {
                question: number(f[1]),
                named_outcome_template_instance: InstanceKey { id: text(f[2]), keyword_to_value: vec![] },
            },
            "O12" => OutcomeKey::SetSubDeployers(
                items(f[1])
                    .into_iter()
                    .map(|e| {
                        let p: Vec<&str> = e.split('/').collect();
                        SubDeployerKey {
                            variant: p[0].parse().unwrap(),
                            user: address(p[1]),
                            allowed: flag(p[2]),
                        }
                    })
                    .collect(),
            ),
            _ => panic!("spec {spec}"),
        }),
    }
}

fn kind_index(o: &OutcomeKey) -> u8 {
    use OutcomeKey::*;
    match o {
        RegisterTokensAndStandaloneOutcome(_) => 0,
        RegisterTokensAndQuestion { .. } => 1,
        SettleOutcome(_) => 2,
        SettleQuestion2 { .. } => 3,
        ChangeOutcomeDescription { .. } => 4,
        RegisterAndAssociateNamedOutcome { .. } => 5,
        ChangeQuestionDescription { .. } => 6,
        RegisterTemplate(_) => 7,
        RegisterTemplateGroup { .. } => 8,
        RegisterStandaloneOutcomeFromTemplate(_) => 9,
        RegisterQuestionFromTemplate { .. } => 10,
        RegisterAndAssociateNamedOutcomeFromTemplate { .. } => 11,
        SetSubDeployers(_) => 12,
    }
}

struct Pair<'a> {
    a: &'a str,
    b: &'a str,
    want: Option<Ordering>,
}

fn load() -> (BTreeMap<&'static str, VoteKey>, Vec<Pair<'static>>) {
    let mut votes = BTreeMap::new();
    for line in VOTES.lines().skip(1) {
        let (name, spec) = line.split_once('\t').unwrap();
        votes.insert(name, key(spec));
    }
    let pairs = PAIRS
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let want = match f[2] {
                "-1" => Some(Ordering::Less),
                "0" => Some(Ordering::Equal),
                "1" => Some(Ordering::Greater),
                r if r.starts_with("unmodelled:") => None,
                r => panic!("pair result {r}"),
            };
            Pair { a: f[0], b: f[1], want }
        })
        .collect();
    (votes, pairs)
}

fn mismatches(cmp: impl Fn(&VoteKey, &VoteKey) -> Ordering) -> usize {
    let (votes, pairs) = load();
    pairs
        .iter()
        .filter(|p| p.want.is_some_and(|w| cmp(&votes[p.a], &votes[p.b]) != w))
        .count()
}

#[test]
fn vote_key_order_matches_interpreted_pairs() {
    let (votes, pairs) = load();
    assert_eq!(votes.len(), 72);
    assert_eq!(pairs.len(), 72 * 72);
    let mut interpreted = 0;
    let mut unmodelled = 0;
    for p in &pairs {
        let (a, b) = (&votes[p.a], &votes[p.b]);
        match p.want {
            Some(want) => {
                assert_eq!(a.cmp(b), want, "{} vs {}", p.a, p.b);
                interpreted += 1;
            }
            None => {
                // Only same-kind O votes whose interpreted leading fields agree reach an uninterpreted compare.
                match (a, b) {
                    (VoteKey::O(x), VoteKey::O(y)) => assert_eq!(kind_index(x), kind_index(y), "{} {}", p.a, p.b),
                    _ => panic!("unmodelled outside O: {} {}", p.a, p.b),
                }
                unmodelled += 1;
            }
        }
    }
    assert_eq!((interpreted, unmodelled), (5_170, 14));
    // A key is tracked as its own entry: only identical interpreted votes compare equal.
    assert_eq!(pairs.iter().filter(|p| p.want == Some(Ordering::Equal)).count(), 60);
}

#[test]
fn vote_key_order_model_controls() {
    // Each wrong order differs from the interpreted rows.
    let q_flag_first = mismatches(|a, b| match (a, b) {
        (VoteKey::Q(ua, fa), VoteKey::Q(ub, fb)) => (fa, ua).cmp(&(fb, ub)),
        _ => a.cmp(b),
    });
    let e_signed = mismatches(|a, b| match (a, b) {
        (VoteKey::E { token: ta, .. }, VoteKey::E { token: tb, .. }) if ta != tb => (*ta as i64).cmp(&(*tb as i64)),
        _ => a.cmp(b),
    });
    let p_and_g_one_variant = mismatches(|a, b| {
        let merge = |k: &VoteKey| match k {
            VoteKey::G(t, f) => VoteKey::P(t.clone(), *f),
            k => k.clone(),
        };
        merge(a).cmp(&merge(b))
    });
    let sub_deployers_in_layout_order = mismatches(|a, b| match (a, b) {
        (VoteKey::O(OutcomeKey::SetSubDeployers(x)), VoteKey::O(OutcomeKey::SetSubDeployers(y))) => {
            let layout = |v: &Vec<SubDeployerKey>| v.iter().map(|e| (e.allowed, e.variant, e.user)).collect::<Vec<_>>();
            layout(x).cmp(&layout(y))
        }
        _ => a.cmp(b),
    });
    let args_texts_first = mismatches(|a, b| match (a, b) {
        (
            VoteKey::O(OutcomeKey::RegisterTokensAndStandaloneOutcome(x)),
            VoteKey::O(OutcomeKey::RegisterTokensAndStandaloneOutcome(y)),
        ) => (&x.name_and_description, &x.side_names, x.quote_token).cmp(&(
            &y.name_and_description,
            &y.side_names,
            y.quote_token,
        )),
        _ => a.cmp(b),
    });
    let dataful_kind_last = mismatches(|a, b| match (a, b) {
        (VoteKey::O(x), VoteKey::O(y)) if kind_index(x) != kind_index(y) => {
            let rank = |o: &OutcomeKey| if kind_index(o) == 8 { 13 } else { kind_index(o) };
            rank(x).cmp(&rank(y))
        }
        _ => a.cmp(b),
    });
    let longer_text_first = mismatches(|a, b| match (a, b) {
        (VoteKey::D(x), VoteKey::D(y)) => y.len().cmp(&x.len()).then(x.cmp(y)),
        _ => a.cmp(b),
    });
    let counts = [
        q_flag_first,
        e_signed,
        p_and_g_one_variant,
        sub_deployers_in_layout_order,
        args_texts_first,
        dataful_kind_last,
        longer_text_first,
    ];
    println!("model controls (rows changed): {counts:?}");
    assert!(counts.iter().all(|&c| c > 0), "{counts:?}");
}
