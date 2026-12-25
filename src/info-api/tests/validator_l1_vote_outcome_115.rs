//! RE-015 #3921: validatorL1Votes rows that vote on an outcome deploy operation (`O`).
//!
//! `vectors.tsv` holds the bodies that the #115 reply selector `0x2f00c30` wrote for 30
//! validatorL1Votes replies whose rows carry `O` actions of all 13 kinds (writer
//! `0x2f10d70`), interpreted from the pinned ELF by
//! `research/work-items/RE-015-i3921-validator-l1-vote-outcome-115/replay.py`. Every row is
//! rebuilt here from the same input and written by `validator_l1_votes_json`.
use info_api::response::extended::{
    validator_l1_votes_json, OutcomeArgsVote, OutcomeDeployVote, OutcomeSettlementVote,
    OutcomeSubDeployerVariant, OutcomeTemplateHint, OutcomeTemplateRole, PricedTemplateInstanceVote,
    SubDeployerVote, TemplateInstanceVote, TemplateVote, ValidatorL1VoteAction,
    ValidatorL1VoteEntry,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-015-i3921-validator-l1-vote-outcome-115/vectors.tsv"
);

/// The packet's input notation: `[..]` list, `h<hex>` bytes, `a<hex>` address,
/// `-` none, else an unsigned integer.
#[derive(Clone, Debug)]
enum V {
    List(Vec<V>),
    Bytes(Vec<u8>),
    Addr(Vec<u8>),
    None,
    U(u64),
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn parse(s: &str, i: &mut usize) -> V {
    let b = s.as_bytes();
    if b[*i] == b'[' {
        *i += 1;
        let mut items = Vec::new();
        while b[*i] != b']' {
            items.push(parse(s, i));
            if b[*i] == b',' {
                *i += 1;
            }
        }
        *i += 1;
        return V::List(items);
    }
    let start = *i;
    while *i < b.len() && b[*i] != b',' && b[*i] != b']' {
        *i += 1;
    }
    let tok = &s[start..*i];
    match tok.as_bytes()[0] {
        b'h' => V::Bytes(hex(&tok[1..])),
        b'a' => V::Addr(hex(&tok[1..])),
        b'-' => V::None,
        _ => V::U(tok.parse().unwrap()),
    }
}

impl V {
    fn list(&self) -> &[V] {
        match self {
            V::List(v) => v,
            other => panic!("not a list: {other:?}"),
        }
    }
    fn u(&self) -> u64 {
        match self {
            V::U(v) => *v,
            other => panic!("not u64: {other:?}"),
        }
    }
    fn text(&self) -> String {
        let V::Bytes(b) = self else {
            panic!("text {self:?}")
        };
        String::from_utf8(b.clone()).unwrap()
    }
    fn addr(&self) -> [u8; 20] {
        let V::Addr(a) = self else {
            panic!("address {self:?}")
        };
        a.as_slice().try_into().unwrap()
    }
}

fn pair(a: &V, b: &V) -> (String, String) {
    (a.text(), b.text())
}

/// quote, name, description, side 0, side 1 (the builder's order).
fn args(f: &[V]) -> OutcomeArgsVote {
    OutcomeArgsVote {
        quote_token: f[0].u(),
        name_and_description: pair(&f[1], &f[2]),
        side_names: pair(&f[3], &f[4]),
    }
}

/// outcome, settleFraction, details, name, description, side 0, side 1.
fn settlement(v: &V) -> OutcomeSettlementVote {
    let f = v.list();
    OutcomeSettlementVote {
        outcome: f[0].u(),
        settle_fraction: f[1].text(),
        details: f[2].text(),
        name_and_description: pair(&f[3], &f[4]),
        side_names: pair(&f[5], &f[6]),
    }
}

/// id, role, name, description, map container (`[0]` tree, `[1, cap, head]` ring), pairs.
fn template(v: &V) -> TemplateVote {
    let f = v.list();
    let role = f[1].list();
    TemplateVote {
        id: f[0].text(),
        role: match role[0].u() {
            0 => OutcomeTemplateRole::StandaloneOutcome {
                side_names: [role[1].text(), role[2].text()],
            },
            1 => OutcomeTemplateRole::Question,
            2 => OutcomeTemplateRole::QuestionOutcome {
                parent: role[1].text(),
            },
            other => panic!("template role {other}"),
        },
        name_and_description: pair(&f[2], &f[3]),
        keyword_to_hint: f[5]
            .list()
            .iter()
            .map(|p| {
                let hint = [
                    OutcomeTemplateHint::DateTime,
                    OutcomeTemplateHint::Date,
                    OutcomeTemplateHint::String,
                    OutcomeTemplateHint::ShortString,
                    OutcomeTemplateHint::HlPerp,
                    OutcomeTemplateHint::UInt,
                    OutcomeTemplateHint::UDecimal,
                ][p.list()[1].u() as usize];
                (p.list()[0].text(), hint)
            })
            .collect(),
    }
}

fn values(v: &V) -> Vec<(String, String)> {
    v.list()
        .iter()
        .map(|p| pair(&p.list()[0], &p.list()[1]))
        .collect()
}

/// id, map container, pairs.
fn instance(v: &V) -> TemplateInstanceVote {
    let f = v.list();
    TemplateInstanceVote {
        id: f[0].text(),
        keyword_to_value: values(&f[2]),
    }
}

/// id, deployerFeeScale, map container, pairs.
fn priced_instance(v: &V) -> PricedTemplateInstanceVote {
    let f = v.list();
    PricedTemplateInstanceVote {
        id: f[0].text(),
        deployer_fee_scale: f[1].text(),
        keyword_to_value: values(&f[3]),
    }
}

fn operation(v: &V) -> OutcomeDeployVote {
    let f = v.list();
    match f[0].u() {
        0 => OutcomeDeployVote::RegisterTokensAndStandaloneOutcome(args(&f[1..])),
        1 => OutcomeDeployVote::RegisterTokensAndQuestion {
            quote_token: f[1].u(),
            question_name_and_description: pair(&f[2], &f[3]),
            fallback_name_and_description: pair(&f[4], &f[5]),
            named_outcomes: f[6]
                .list()
                .iter()
                .map(|p| pair(&p.list()[0], &p.list()[1]))
                .collect(),
        },
        2 => OutcomeDeployVote::SettleOutcome(settlement(&f[1])),
        3 => OutcomeDeployVote::SettleQuestion2 {
            question: f[1].u(),
            name_and_description: pair(&f[2], &f[3]),
            outcome_settlements: f[4].list().iter().map(settlement).collect(),
        },
        4 => OutcomeDeployVote::ChangeOutcomeDescription {
            outcome: f[1].u(),
            description: f[2].text(),
        },
        5 => OutcomeDeployVote::RegisterAndAssociateNamedOutcome {
            question: f[1].u(),
            args: args(&f[2..]),
        },
        6 => OutcomeDeployVote::ChangeQuestionDescription {
            question: f[1].u(),
            description: f[2].text(),
        },
        7 => OutcomeDeployVote::RegisterTemplate(template(&f[1])),
        8 => OutcomeDeployVote::RegisterTemplateGroup {
            question_template: template(&f[1]),
            named_outcome_templates: f[2].list().iter().map(template).collect(),
        },
        9 => OutcomeDeployVote::RegisterStandaloneOutcomeFromTemplate(priced_instance(&f[1])),
        10 => OutcomeDeployVote::RegisterQuestionFromTemplate {
            question_template_instance: priced_instance(&f[1]),
            named_outcome_template_instances: f[2].list().iter().map(instance).collect(),
        },
        11 => OutcomeDeployVote::RegisterAndAssociateNamedOutcomeFromTemplate {
            question: f[1].u(),
            named_outcome_template_instance: instance(&f[2]),
        },
        12 => OutcomeDeployVote::SetSubDeployers(
            f[1].list()
                .iter()
                .map(|r| {
                    let r = r.list();
                    SubDeployerVote {
                        variant: [
                            OutcomeSubDeployerVariant::RegisterAndAssociateNamedOutcomeFromTemplate,
                            OutcomeSubDeployerVariant::RegisterQuestionFromTemplate,
                            OutcomeSubDeployerVariant::RegisterStandaloneOutcomeFromTemplate,
                            OutcomeSubDeployerVariant::SettleOutcome,
                            OutcomeSubDeployerVariant::SettleQuestion,
                        ][r[0].u() as usize],
                        user: r[1].addr(),
                        allowed: r[2].u() != 0,
                    }
                })
                .collect(),
        ),
        other => panic!("operation kind {other}"),
    }
}

/// Action input: jump-table entry of 0x2ee2f60, then the fields.
fn action(v: &V) -> ValidatorL1VoteAction {
    let f = v.list();
    match f[0].u() {
        0 => ValidatorL1VoteAction::D(f[1].text()),
        3 => ValidatorL1VoteAction::DisablePerpDex(f[1].text(), f[2].u() != 0),
        5 => ValidatorL1VoteAction::OutcomeDeploy(operation(&f[1])),
        other => panic!("action entry {other} not used by this packet"),
    }
}

fn rows(input: &V) -> Vec<ValidatorL1VoteEntry> {
    input
        .list()
        .iter()
        .map(|row| {
            let r = row.list();
            ValidatorL1VoteEntry {
                votes: match &r[0] {
                    V::None => None,
                    voters => Some(voters.list().iter().map(V::addr).collect()),
                },
                action: action(&r[1]),
                expire_time: r[2].u(),
                quorum_reached: r[3].u() != 0,
            }
        })
        .collect()
}

fn cases() -> Vec<(V, String)> {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some("input\tstatus\tbody"));
    lines
        .map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            assert_eq!(cols.len(), 3, "{line}");
            assert_eq!(cols[1], "200");
            let mut i = 0;
            let v = parse(cols[0], &mut i);
            assert_eq!(i, cols[0].len());
            (v, cols[2].to_string())
        })
        .collect()
}

#[test]
fn outcome_vote_rows_equal_node_bodies() {
    let cases = cases();
    assert_eq!(cases.len(), 30);
    let mut kinds = std::collections::HashSet::new();
    for (input, body) in &cases {
        for r in rows(input) {
            if let ValidatorL1VoteAction::OutcomeDeploy(op) = &r.action {
                kinds.insert(std::mem::discriminant(op));
            }
        }
        assert_eq!(
            &validator_l1_votes_json(&rows(input)),
            body,
            "input {input:?}"
        );
    }
    assert_eq!(kinds.len(), 13, "all 13 kinds are exercised");
}

#[test]
fn settlement_order_is_the_stored_order() {
    // The node writes the set in iteration order; reversing the stored rows must change the
    // body of the two-settlement reply.
    let cases = cases();
    let (input, body) = cases
        .iter()
        .find(|(_, b)| b.contains(r#""outcomeSettlements":[{"outcome":3"#))
        .unwrap();
    let mut r = rows(input);
    let ValidatorL1VoteAction::OutcomeDeploy(OutcomeDeployVote::SettleQuestion2 {
        outcome_settlements,
        ..
    }) = &mut r[0].action
    else {
        panic!("settleQuestion2 row")
    };
    outcome_settlements.reverse();
    assert_ne!(&validator_l1_votes_json(&r), body);
}
