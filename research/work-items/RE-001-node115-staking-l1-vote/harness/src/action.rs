// SPDX-License-Identifier: MIT
//! The vote action, 0xb0 bytes. Variants and fields follow src/node115-alt-trading-action-serialize, without serde and
//! without the derived ordering, which only the map entry (0x3cc87b0) uses.
#![allow(dead_code)]
use crate::Address;
use crate::l1_map::L1Map;
use std::cmp::Ordering;
use std::collections::BTreeSet;

pub struct Text(pub String);
pub struct Index(pub u64);
pub struct Unvalidated<T>(pub T);
pub struct User(pub Address);
pub struct NameAndDescription { pub name: Text, pub description: Text }
pub struct SideNames(pub [Text; 2]);
pub struct OutcomeArgs { pub quote_token: Index, pub name_and_description: NameAndDescription, pub side_names: SideNames }
pub struct OutcomeSettlement {
    pub outcome: Index,
    pub settle_fraction: Text,
    pub details: Text,
    pub name_and_description: NameAndDescription,
    pub side_names: SideNames,
}
pub enum HintKind { DateTime, Date, String, ShortString, HlPerp, UInt, UDecimal }
pub enum TemplateRole { StandaloneOutcome { side_names: SideNames }, Question, QuestionOutcome { parent: Text } }
pub struct Template {
    pub id: Text,
    pub role: TemplateRole,
    pub name_and_description: NameAndDescription,
    pub keyword_to_hint: Unvalidated<L1Map<Text, HintKind>>,
}
pub struct TemplateInstance { pub id: Text, pub keyword_to_value: Unvalidated<L1Map<Text, Text>> }
pub struct PricedTemplateInstance {
    pub id: Text,
    pub keyword_to_value: Unvalidated<L1Map<Text, Text>>,
    pub deployer_fee_scale: Text,
}
pub enum SubDeployerVariant { NamedOutcomeFromTemplate, QuestionFromTemplate, StandaloneFromTemplate, SettleOutcome, SettleQuestion }
pub struct SetSubDeployerInput { pub variant: SubDeployerVariant, pub user: Address, pub allowed: bool }
pub struct RegisterTokensAndQuestion {
    pub quote_token: Index,
    pub question: NameAndDescription,
    pub fallback: NameAndDescription,
    pub named_outcomes: Unvalidated<Vec<(Text, Text)>>,
}
pub struct SettleQuestion2 {
    pub question: Index,
    pub outcome_settlements: Unvalidated<BTreeSet<OutcomeSettlement>>,
    pub name_and_description: NameAndDescription,
}
pub struct RegisterTemplateGroup { pub question_template: Template, pub named_outcome_templates: Unvalidated<Vec<Template>> }
pub enum OutcomeDeployOperation {
    RegisterTokensAndStandaloneOutcome(OutcomeArgs),
    RegisterTokensAndQuestion(RegisterTokensAndQuestion),
    SettleOutcome(OutcomeSettlement),
    SettleQuestion2(SettleQuestion2),
    ChangeOutcomeDescription { outcome: Index, description: Text },
    RegisterAndAssociateNamedOutcome { question: Index, args: OutcomeArgs },
    ChangeQuestionDescription { question: Index, description: Text },
    RegisterTemplate(Template),
    RegisterTemplateGroup(RegisterTemplateGroup),
    RegisterStandaloneOutcomeFromTemplate(PricedTemplateInstance),
    RegisterQuestionFromTemplate { question: PricedTemplateInstance, named_outcomes: Unvalidated<Vec<TemplateInstance>> },
    RegisterAndAssociateNamedOutcomeFromTemplate { question: Index, named_outcome: TemplateInstance },
    SetSubDeployers(Unvalidated<Vec<SetSubDeployerInput>>),
}
pub enum VoteAction {
    D(Text),
    Q(User, bool),
    C(Unvalidated<Text>, User),
    P(Unvalidated<Text>, bool),
    G(Unvalidated<Text>, bool),
    O(OutcomeDeployOperation),
    E {
        token: Unvalidated<Index>,
        technical_staker: User,
        treasury_staker: User,
        treasury_evm_address: Address,
        evm_rebalance_contract: Address,
    },
}

#[allow(improper_ctypes)]
unsafe extern "Rust" {
    /// 0x452b0a0: the derived ordering.
    safe fn compare_actions(a: &VoteAction, b: &VoteAction) -> Ordering;
}
impl Ord for VoteAction {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_actions(self, other)
    }
}
impl PartialOrd for VoteAction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for VoteAction {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for VoteAction {}

impl VoteAction {
    /// The share of the weight that a vote needs.
    pub fn fraction(&self) -> f64 {
        use OutcomeDeployOperation::*;
        match self {
            Self::O(operation) => match operation {
                ChangeOutcomeDescription { .. }
                | RegisterAndAssociateNamedOutcome { .. }
                | ChangeQuestionDescription { .. }
                | RegisterAndAssociateNamedOutcomeFromTemplate { .. }
                | SetSubDeployers(_) => 0.2,
                RegisterTokensAndStandaloneOutcome(_)
                | RegisterTokensAndQuestion(_)
                | SettleOutcome(_)
                | SettleQuestion2(_)
                | RegisterTemplate(_)
                | RegisterTemplateGroup(_)
                | RegisterStandaloneOutcomeFromTemplate(_)
                | RegisterQuestionFromTemplate { .. } => 0.05,
            },
            _ => 2.0 / 3.0,
        }
    }
}
