//! The replies of `validatorL1Votes` and `outcomeTemplates` from the vote tracker and the outcome
//! markets, which the votes of signed blocks change. Evidence:
//! `research/work-items/RE-012-i11361-live-vote-and-halt-replies`.
//!
//! `Err` is a value that no block writes: a text that is not UTF-8, an unknown number, or the
//! settlement of a question, whose set #115 lists in an order that is not known (`0x38ff720`).

use action_dispatch::l1_vote::{
    InstanceKey, OutcomeArgsKey, OutcomeKey, PricedInstanceKey, SettlementKey, SubDeployerKey, TemplateKey,
    TemplateRole, TrackedVote, TrackerTime, VoteKey, VoteText,
};
use info_api::response::extended::{
    OutcomeArgsVote, OutcomeDeployVote, OutcomeSettlementVote, OutcomeSubDeployerVariant as Permission,
    OutcomeTemplateEntry, OutcomeTemplateHint as Hint, OutcomeTemplateRole, PricedTemplateInstanceVote,
    SubDeployerVote, TemplateInstanceVote, TemplateVote, ValidatorL1VoteAction, ValidatorL1VoteEntry,
    outcome_templates_json, validator_l1_votes_json,
};

use crate::l1_votes::{L1Votes, Outcomes};

type Read<T> = Result<T, &'static str>;

fn text(bytes: &[u8]) -> Read<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| "a stored text is not UTF-8")
}

fn pair((a, b): &(VoteText, VoteText)) -> Read<(String, String)> {
    Ok((text(a)?, text(b)?))
}

fn list<K, V>(rows: &[K], read: impl Fn(&K) -> Read<V>) -> Read<Vec<V>> {
    rows.iter().map(read).collect()
}

fn args(args: &OutcomeArgsKey) -> Read<OutcomeArgsVote> {
    Ok(OutcomeArgsVote {
        quote_token: args.quote_token,
        name_and_description: pair(&args.name_and_description)?,
        side_names: pair(&args.side_names)?,
    })
}

fn settlement(settlement: &SettlementKey) -> Read<OutcomeSettlementVote> {
    Ok(OutcomeSettlementVote {
        outcome: settlement.outcome,
        settle_fraction: text(&settlement.settle_fraction)?,
        details: text(&settlement.details)?,
        name_and_description: pair(&settlement.name_and_description)?,
        side_names: pair(&settlement.side_names)?,
    })
}

fn role(role: &TemplateRole) -> Read<OutcomeTemplateRole> {
    Ok(match role {
        TemplateRole::StandaloneOutcome([a, b]) => {
            OutcomeTemplateRole::StandaloneOutcome { side_names: [text(a)?, text(b)?] }
        }
        TemplateRole::Question => OutcomeTemplateRole::Question,
        TemplateRole::QuestionOutcome(parent) => OutcomeTemplateRole::QuestionOutcome { parent: text(parent)? },
    })
}

/// The table at `0x642320`.
fn hint((keyword, hint): &(VoteText, u8)) -> Read<(String, Hint)> {
    let hints = [Hint::DateTime, Hint::Date, Hint::String, Hint::ShortString, Hint::HlPerp, Hint::UInt, Hint::UDecimal];
    Ok((text(keyword)?, *hints.get(usize::from(*hint)).ok_or("a stored keyword hint is unknown")?))
}

fn template(template: &TemplateKey) -> Read<TemplateVote> {
    Ok(TemplateVote {
        id: text(&template.id)?,
        role: role(&template.role)?,
        name_and_description: pair(&template.name_and_description)?,
        keyword_to_hint: list(&template.keyword_to_hint, hint)?,
    })
}

fn instance(instance: &InstanceKey) -> Read<TemplateInstanceVote> {
    Ok(TemplateInstanceVote { id: text(&instance.id)?, keyword_to_value: list(&instance.keyword_to_value, pair)? })
}

fn priced(instance: &PricedInstanceKey) -> Read<PricedTemplateInstanceVote> {
    Ok(PricedTemplateInstanceVote {
        id: text(&instance.id)?,
        keyword_to_value: list(&instance.keyword_to_value, pair)?,
        deployer_fee_scale: text(&instance.deployer_fee_scale)?,
    })
}

/// The table at `0x641f54`.
fn sub_deployer(row: &SubDeployerKey) -> Read<SubDeployerVote> {
    let permissions = [
        Permission::RegisterAndAssociateNamedOutcomeFromTemplate,
        Permission::RegisterQuestionFromTemplate,
        Permission::RegisterStandaloneOutcomeFromTemplate,
        Permission::SettleOutcome,
        Permission::SettleQuestion,
    ];
    let variant = *permissions.get(usize::from(row.variant)).ok_or("a stored permission is unknown")?;
    Ok(SubDeployerVote { variant, user: row.user, allowed: row.allowed })
}

fn operation(vote: &OutcomeKey) -> Read<OutcomeDeployVote> {
    use OutcomeDeployVote as Vote;
    Ok(match vote {
        OutcomeKey::RegisterTokensAndStandaloneOutcome(outcome) => {
            Vote::RegisterTokensAndStandaloneOutcome(args(outcome)?)
        }
        OutcomeKey::RegisterTokensAndQuestion {
            quote_token,
            question_name_and_description,
            fallback_name_and_description,
            named_outcomes,
        } => Vote::RegisterTokensAndQuestion {
            quote_token: *quote_token,
            question_name_and_description: pair(question_name_and_description)?,
            fallback_name_and_description: pair(fallback_name_and_description)?,
            named_outcomes: list(named_outcomes, pair)?,
        },
        OutcomeKey::SettleOutcome(outcome) => Vote::SettleOutcome(settlement(outcome)?),
        OutcomeKey::SettleQuestion2 { .. } => return Err("the order of the settlements of a question is not known"),
        OutcomeKey::ChangeOutcomeDescription { outcome, description } => {
            Vote::ChangeOutcomeDescription { outcome: *outcome, description: text(description)? }
        }
        OutcomeKey::RegisterAndAssociateNamedOutcome { question, args: outcome } => {
            Vote::RegisterAndAssociateNamedOutcome { question: *question, args: args(outcome)? }
        }
        OutcomeKey::ChangeQuestionDescription { question, description } => {
            Vote::ChangeQuestionDescription { question: *question, description: text(description)? }
        }
        OutcomeKey::RegisterTemplate(new) => Vote::RegisterTemplate(template(new)?),
        OutcomeKey::RegisterTemplateGroup { question_template, named_outcome_templates } => {
            Vote::RegisterTemplateGroup {
                question_template: template(question_template)?,
                named_outcome_templates: list(named_outcome_templates, template)?,
            }
        }
        OutcomeKey::RegisterStandaloneOutcomeFromTemplate(new) => {
            Vote::RegisterStandaloneOutcomeFromTemplate(priced(new)?)
        }
        OutcomeKey::RegisterQuestionFromTemplate { question_template_instance, named_outcome_template_instances } => {
            Vote::RegisterQuestionFromTemplate {
                question_template_instance: priced(question_template_instance)?,
                named_outcome_template_instances: list(named_outcome_template_instances, instance)?,
            }
        }
        OutcomeKey::RegisterAndAssociateNamedOutcomeFromTemplate { question, named_outcome_template_instance } => {
            Vote::RegisterAndAssociateNamedOutcomeFromTemplate {
                question: *question,
                named_outcome_template_instance: instance(named_outcome_template_instance)?,
            }
        }
        OutcomeKey::SetSubDeployers(rows) => Vote::SetSubDeployers(list(rows, sub_deployer)?),
    })
}

fn action(key: &VoteKey) -> Read<ValidatorL1VoteAction> {
    use ValidatorL1VoteAction as Action;
    Ok(match key {
        VoteKey::D(coin) => Action::D(text(coin)?),
        VoteKey::Q(user, on) => Action::QuarantineUser(*user, *on),
        VoteKey::C(name, user) => Action::CanonicalTokenDeployer(text(name)?, *user),
        VoteKey::P(dex, on) => Action::DisablePerpDex(text(dex)?, *on),
        VoteKey::G(coin, on) => Action::AllowHip3GrowthMode(text(coin)?, *on),
        VoteKey::O(vote) => Action::OutcomeDeploy(operation(vote)?),
        VoteKey::E { token, technical_staker, treasury_staker, treasury_evm_address, evm_rebalance_contract } => {
            Action::ModifyAqav2 {
                token: *token,
                technical_staker: *technical_staker,
                treasury_staker: *treasury_staker,
                treasury_evm_address: *treasury_evm_address,
                evm_rebalance_contract: *evm_rebalance_contract,
            }
        }
    })
}

/// Unix milliseconds, zero before 1970. #115 does this at `0x2360e2d` for the first vote and at
/// `0x2361166` for the others.
fn expire_time(at: TrackerTime) -> u64 {
    let seconds = at.days.saturating_sub(719_163).saturating_mul(86_400).saturating_add(at.secs.into());
    let millis = seconds.saturating_mul(1_000).saturating_add((at.nanos / 1_000_000).into());
    u64::try_from(millis).unwrap_or(0)
}

/// `0x2360db0`. `0x26994a0` takes the validators of the round and not its signers, and nothing
/// without a round.
fn row((key, vote): (&VoteKey, &TrackedVote)) -> Read<ValidatorL1VoteEntry> {
    Ok(ValidatorL1VoteEntry {
        expire_time: expire_time(vote.expires),
        action: action(key)?,
        votes: vote.round.as_ref().map(|round| round.validators.clone()),
        quorum_reached: vote.finished,
    })
}

/// `0x2666fe0`: the votes by the millisecond in which they expire. Equal ones stay in the order of
/// the tracker. Without a tracker, blocks take no vote and there is none.
pub(super) fn votes_json(votes: Option<&L1Votes>) -> Read<String> {
    let mut rows = votes.into_iter().flat_map(L1Votes::rows).map(row).collect::<Read<Vec<_>>>()?;
    rows.sort_by_key(|row| row.expire_time);
    Ok(validator_l1_votes_json(&rows))
}

/// `0x2ee44b0`: the templates in the order of their IDs.
pub(super) fn templates_json(outcomes: Option<&Outcomes>) -> Read<String> {
    let entry = |stored: &TemplateKey| {
        let TemplateVote { id, role, name_and_description: (name, description), keyword_to_hint } = template(stored)?;
        Ok(OutcomeTemplateEntry { id, role, name, description, keywords: keyword_to_hint })
    };
    let rows = outcomes.into_iter().flat_map(Outcomes::templates).map(entry).collect::<Read<Vec<_>>>()?;
    Ok(outcome_templates_json(&rows))
}

#[cfg(test)]
mod tests {
    use action_dispatch::l1_vote::VoteRound;
    use node115_base::bucket_guard::BucketGuard;
    use serde::Deserialize;
    use serde_json::Value;

    use super::*;

    #[derive(Deserialize)]
    struct Votes {
        case: String,
        rows: Vec<Row>,
        body: String,
    }

    #[derive(Deserialize)]
    struct Row {
        key: Vec<Value>,
        round: Option<Round>,
        expires: (i64, u32, u32),
        finished: bool,
    }

    #[derive(Deserialize)]
    struct Round {
        pending: bool,
        validators: Vec<String>,
        signers: Vec<String>,
    }

    #[derive(Deserialize)]
    struct Templates {
        case: String,
        templates: Vec<TemplateKey>,
        body: String,
    }

    fn read<T: serde::de::DeserializeOwned>(lines: &str) -> Vec<T> {
        lines.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    fn votes() -> Vec<Votes> {
        read(include_str!("../../../../research/work-items/RE-012-i11361-live-vote-and-halt-replies/votes.jsonl"))
    }

    fn address(hex: &str) -> [u8; 20] {
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }

    fn key(row: &[Value]) -> VoteKey {
        let text = |at: usize| row[at].as_str().unwrap().as_bytes().to_vec();
        let user = |at: usize| address(row[at].as_str().unwrap());
        let on = |at: usize| row[at].as_u64().unwrap() == 1;
        match row[0].as_str().unwrap() {
            "D" => VoteKey::D(text(1)),
            "Q" => VoteKey::Q(user(1), on(2)),
            "C" => VoteKey::C(text(1), user(2)),
            "P" => VoteKey::P(text(1), on(2)),
            "G" => VoteKey::G(text(1), on(2)),
            "O" => VoteKey::O(serde_json::from_value(row[1].clone()).unwrap()),
            "E" => VoteKey::E {
                token: row[1].as_u64().unwrap(),
                technical_staker: user(2),
                treasury_staker: user(3),
                treasury_evm_address: user(4),
                evm_rebalance_contract: user(5),
            },
            other => panic!("{other}"),
        }
    }

    fn tracker(rows: &[Row]) -> L1Votes {
        let mut votes = L1Votes::new(0.25, true, BucketGuard::new(1));
        // The last first: the order of the reply is that of the keys.
        for row in rows.iter().rev() {
            let set = |users: &[String]| users.iter().map(|user| address(user)).collect();
            let (days, secs, nanos) = row.expires;
            let vote = TrackedVote {
                weights: Default::default(),
                fraction: 2.0 / 3.0,
                expires: TrackerTime { days, secs, nanos },
                finished: row.finished,
                signer_fraction: 0.25,
                round: row.round.as_ref().map(|round| VoteRound {
                    pending: round.pending,
                    validators: set(&round.validators),
                    signers: set(&round.signers),
                }),
            };
            assert_eq!(votes.tracker_mut().tracked.insert(key(&row.key), vote), None);
        }
        votes
    }

    #[test]
    fn votes_are_listed_as_node115_lists_them() {
        let (mut answered, mut rows) = (0, 0);
        for vector in votes() {
            let votes = tracker(&vector.rows);
            // What a checkpoint keeps gives the same reply.
            let bytes = L1Votes::encode(Some(&votes));
            let kept = L1Votes::decode(&mut &bytes[..]).unwrap().unwrap();
            assert_eq!(kept, votes, "{}", vector.case);
            if vector.case == "a question settlement" {
                assert!(vector.body.contains(r#""outcomeSettlements":[{"outcome":3"#));
                assert_eq!(votes_json(Some(&votes)), Err("the order of the settlements of a question is not known"));
                continue;
            }
            assert_eq!(votes_json(Some(&kept)).as_deref(), Ok(&vector.body[..]), "{}", vector.case);
            answered += 1;
            rows += vector.rows.len();
        }
        assert_eq!((answered, rows), (39, 183));
        assert_eq!(votes_json(None).as_deref(), Ok("[]"));
    }

    #[test]
    fn templates_are_listed_as_node115_lists_them() {
        let vectors: Vec<Templates> = read(include_str!(
            "../../../../research/work-items/RE-012-i11361-live-vote-and-halt-replies/templates.jsonl"
        ));
        assert_eq!(vectors.len(), 5);
        for vector in vectors {
            let templates = vector.templates.into_iter().rev().collect();
            let outcomes = Outcomes::new(false, [].into(), [].into(), templates);
            let bytes = Outcomes::encode(Some(&outcomes));
            let kept = Outcomes::decode(&mut &bytes[..]).unwrap();
            for outcomes in [Some(&outcomes), kept.as_ref()] {
                assert_eq!(templates_json(outcomes).as_deref(), Ok(&vector.body[..]), "{}", vector.case);
            }
        }
        assert_eq!(templates_json(None).as_deref(), Ok("[]"));
    }

    /// Only a damaged ledger has these, and the request must not take the server down.
    #[test]
    fn a_value_that_no_block_writes_is_an_error() {
        let new = |id: &[u8], hint| TemplateKey {
            id: id.to_vec(),
            role: TemplateRole::Question,
            name_and_description: Default::default(),
            keyword_to_hint: vec![(b"k".to_vec(), hint)],
        };
        for (template, ok) in [(new(b"t", 6), true), (new(b"t", 7), false), (new(&[0xff], 6), false)] {
            let outcomes = Outcomes::new(false, [].into(), [].into(), vec![template.clone()]);
            assert_eq!(templates_json(Some(&outcomes)).is_ok(), ok);
            assert_eq!(action(&VoteKey::O(OutcomeKey::RegisterTemplate(template))).is_ok(), ok);
        }
        for (variant, ok) in [(4, true), (5, false)] {
            let rows = vec![SubDeployerKey { variant, user: [1; 20], allowed: true }];
            assert_eq!(action(&VoteKey::O(OutcomeKey::SetSubDeployers(rows))).is_ok(), ok);
        }
        for (days, ms) in [(i64::MIN, 0), (i64::MAX, i64::MAX as u64)] {
            assert_eq!(expire_time(TrackerTime { days, secs: 86_399, nanos: 999_999_999 }), ms);
        }
    }
}
