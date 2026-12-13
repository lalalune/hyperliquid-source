//! Shared outcome operations at 0x2902a60 and the 0x2912e50 vote keys.
//! Names for the single-letter votes are deliberately left as emitted.
use super::{Address, ContainerMode, Decode, LengthOverflow, Reader, WriteValue, Writer};

type Pair<'a> = (&'a str, &'a str);

macro_rules! labels {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($variant),+ }
        impl WriteValue for $name {
            fn write(self,w:&mut Writer)->Result<(),LengthOverflow> {
                match self { $(Self::$variant => $label),+ }.write(w)
            }
        }
        impl Decode<'_> for $name {
            fn read(r:&mut Reader<'_>)->Option<Self> {
                match <&str>::read(r)? { $($label => Some(Self::$variant),)+ _=>None }
            }
        }
    }
}

pub(super) use labels;

labels!(KeywordHint {
    DateTime => "dateTime", Date => "date", String => "string",
    ShortString => "shortString", HlPerp => "hlPerp", UInt => "uInt", UDecimal => "uDecimal",
});
labels!(SubDeployerPermission {
    RegisterAndAssociateNamedOutcomeFromTemplate => "registerAndAssociateNamedOutcomeFromTemplate",
    RegisterQuestionFromTemplate => "registerQuestionFromTemplate",
    RegisterStandaloneOutcomeFromTemplate => "registerStandaloneOutcomeFromTemplate",
    SettleOutcome => "settleOutcome",
    SettleQuestion => "settleQuestion",
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateRole<'a> {
    StandaloneOutcome { side_names: Pair<'a> },
    Question,
    QuestionOutcome { parent: &'a str },
}
impl WriteValue for TemplateRole<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        match self {
            Self::Question => "question".write(w),
            Self::StandaloneOutcome { side_names } => {
                w.bytes.push(0x81);
                "standaloneOutcome".write(w)?;
                w.structure(1);
                w.entry("sideNames", side_names)
            }
            Self::QuestionOutcome { parent } => {
                w.bytes.push(0x81);
                "questionOutcome".write(w)?;
                w.structure(1);
                w.entry("parent", parent)
            }
        }
    }
}
impl<'a> Decode<'a> for TemplateRole<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        if r.peek()? != 0x81 {
            return (<&str>::read(r)? == "question").then_some(Self::Question);
        }
        r.expect(0x81)?;
        let key = <&str>::read(r)?;
        if r.structure()? != 1 {
            return None;
        }
        match key {
            "standaloneOutcome" => Some(Self::StandaloneOutcome {
                side_names: r.field("sideNames")?,
            }),
            "questionOutcome" => Some(Self::QuestionOutcome {
                parent: r.field("parent")?,
            }),
            _ => None,
        }
    }
}

// The field order is shared by the array writer and the map writer.
// Borrow each record so the nested lists can be written without cloning.
macro_rules! record {
    ($name:ident $(<$lt:lifetime>)? { $($field:ident: $ty:ty => $key:literal),+ $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name $(<$lt>)? { $(pub $field: $ty),+ }
        impl $(<$lt>)? WriteValue for &$name $(<$lt>)? {
            fn write(self, w:&mut Writer)->Result<(),LengthOverflow> {
                w.structure([$($key),+].len() as u8);
                $(w.key($key)?; self.$field.write(w)?;)+
                Ok(())
            }
        }
        impl<'a> Decode<'a> for $name $(<$lt>)? {
            fn read(r:&mut Reader<'a>)->Option<Self> {
                if r.structure()? != [$($key),+].len() as u8 {return None;}
                Some(Self { $($field: r.field($key)?),+ })
            }
        }
    }
}
pub(super) use record;

record!(StandaloneOutcome<'a> {
    quote_token: u64 => "quoteToken",
    name_and_description: Pair<'a> => "nameAndDescription",
    side_names: Pair<'a> => "sideNames",
});
record!(Question<'a> {
    quote_token: u64 => "quoteToken",
    question_name_and_description: Pair<'a> => "questionNameAndDescription",
    fallback_name_and_description: Pair<'a> => "fallbackNameAndDescription",
    named_outcomes: Vec<Pair<'a>> => "namedOutcomes",
});
record!(OutcomeSettlement<'a> {
    outcome: u64 => "outcome",
    settle_fraction: &'a str => "settleFraction",
    details: &'a str => "details",
    name_and_description: Pair<'a> => "nameAndDescription",
    side_names: Pair<'a> => "sideNames",
});
record!(QuestionSettlement<'a> {
    question: u64 => "question",
    outcome_settlements: Vec<OutcomeSettlement<'a>> => "outcomeSettlements",
    name_and_description: Pair<'a> => "nameAndDescription",
});
record!(OutcomeDescription<'a> {
    outcome: u64 => "outcome",
    description: &'a str => "description",
});
record!(QuestionDescription<'a> {
    question: u64 => "question",
    description: &'a str => "description",
});
record!(AssociateNamedOutcome<'a> {
    question: u64 => "question",
    args: StandaloneOutcome<'a> => "args",
});
record!(OutcomeTemplate<'a> {
    id: &'a str => "id",
    role: TemplateRole<'a> => "role",
    name_and_description: Pair<'a> => "nameAndDescription",
    keyword_to_hint: Vec<(&'a str,KeywordHint)> => "keywordToHint",
});
record!(TemplateGroup<'a> {
    question_template: OutcomeTemplate<'a> => "questionTemplate",
    named_outcome_templates: Vec<OutcomeTemplate<'a>> => "namedOutcomeTemplates",
});
record!(TemplateInstance<'a> {
    id: &'a str => "id",
    keyword_to_value: Vec<Pair<'a>> => "keywordToValue",
    deployer_fee_scale: &'a str => "deployerFeeScale",
});
record!(NamedOutcomeTemplateInstance<'a> {
    id: &'a str => "id",
    keyword_to_value: Vec<Pair<'a>> => "keywordToValue",
});
record!(QuestionFromTemplate<'a> {
    question_template_instance: TemplateInstance<'a> => "questionTemplateInstance",
    named_outcome_template_instances: Vec<NamedOutcomeTemplateInstance<'a>> => "namedOutcomeTemplateInstances",
});
record!(AssociateFromTemplate<'a> {
    question: u64 => "question",
    named_outcome_template_instance: NamedOutcomeTemplateInstance<'a> => "namedOutcomeTemplateInstance",
});
record!(SubDeployer {
    variant: SubDeployerPermission => "variant",
    user: Address => "user",
    allowed: bool => "allowed",
});
record!(EvmRebalance {
    token: u64 => "token",
    technical_staker: Address => "technicalStaker",
    treasury_staker: Address => "treasuryStaker",
    treasury_evm_address: Address => "treasuryEvmAddress",
    evm_rebalance_contract: Address => "evmRebalanceContract",
});

impl<'b, T> WriteValue for &'b Vec<T>
where
    &'b T: WriteValue,
{
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.array(self.len())?;
        for item in self {
            item.write(w)?;
        }
        Ok(())
    }
}

// In a validator vote the outer map does not tell us the struct mode.
// Use the first struct marker, skipping the operation key and list header.
fn infer_mode(r: &mut Reader<'_>, compact: bool) -> Option<()> {
    if compact && (0x91..=0x9f).contains(&r.peek()?) {
        r.mode = ContainerMode::Array;
    }
    Some(())
}
macro_rules! operations {
    ($($variant:ident($ty:ident) => $key:literal),+ $(,)?) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum OutcomeOperation<'a> {
            $($variant($ty<'a>),)+
            SetSubDeployers(Vec<SubDeployer>),
        }
        impl WriteValue for &OutcomeOperation<'_> {
            fn write(self,w:&mut Writer)->Result<(),LengthOverflow> {
                w.bytes.push(0x81);
                match self {
                    $(OutcomeOperation::$variant(item)=> { $key.write(w)?; item.write(w) },)+
                    OutcomeOperation::SetSubDeployers(items)=> {
                        "setSubDeployers".write(w)?;
                        items.write(w)
                    }
                }
            }
        }
        impl<'a> OutcomeOperation<'a> {
            fn operation(r:&mut Reader<'a>, compact:bool)->Option<Self> {
                r.expect(0x81)?;
                let key=<&str>::read(r)?;
                if key=="setSubDeployers" {
                    let n=r.array_len()?;
                    if n!=0 {infer_mode(r,compact)?;}
                    let mut items=Vec::new();
                    for _ in 0..n {items.push(SubDeployer::read(r)?);}
                    return Some(Self::SetSubDeployers(items));
                }
                infer_mode(r,compact)?;
                match key {
                    $($key=>Some(Self::$variant($ty::read(r)?)),)+
                    _=>None,
                }
            }
        }
    }
}
operations! {
    RegisterTokensAndStandaloneOutcome(StandaloneOutcome) => "registerTokensAndStandaloneOutcome",
    RegisterTokensAndQuestion(Question) => "registerTokensAndQuestion",
    SettleOutcome(OutcomeSettlement) => "settleOutcome",
    SettleQuestion2(QuestionSettlement) => "settleQuestion2",
    ChangeOutcomeDescription(OutcomeDescription) => "changeOutcomeDescription",
    RegisterAndAssociateNamedOutcome(AssociateNamedOutcome) => "registerAndAssociateNamedOutcome",
    ChangeQuestionDescription(QuestionDescription) => "changeQuestionDescription",
    RegisterTemplate(OutcomeTemplate) => "registerTemplate",
    RegisterTemplateGroup(TemplateGroup) => "registerTemplateGroup",
    RegisterStandaloneOutcomeFromTemplate(TemplateInstance) => "registerStandaloneOutcomeFromTemplate",
    RegisterQuestionFromTemplate(QuestionFromTemplate) => "registerQuestionFromTemplate",
    RegisterAndAssociateNamedOutcomeFromTemplate(AssociateFromTemplate) => "registerAndAssociateNamedOutcomeFromTemplate",
}
impl<'a> Decode<'a> for OutcomeOperation<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Self::operation(r, false)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatorL1Vote<'a> {
    D(&'a str),
    Q(Address, bool),
    C(&'a str, Address),
    P(&'a str, bool),
    G(&'a str, bool),
    O(OutcomeOperation<'a>),
    E(EvmRebalance),
}
impl<'a> ValidatorL1Vote<'a> {
    pub(super) fn write_child(
        &self,
        w: &mut Writer,
        mode: ContainerMode,
    ) -> Result<(), LengthOverflow> {
        match self {
            Self::D(s) => w.column("D", *s),
            Self::Q(user, flag) => w.column("Q", (*user, *flag)),
            Self::C(s, user) => w.column("C", (*s, *user)),
            Self::P(s, flag) => w.column("P", (*s, *flag)),
            Self::G(s, flag) => w.column("G", (*s, *flag)),
            Self::O(op) => {
                w.mode = mode;
                w.bytes[0] += 1;
                "O".write(w)?;
                op.write(w)
            }
            Self::E(item) => {
                w.mode = mode;
                w.bytes[0] += 1;
                "E".write(w)?;
                item.write(w)
            }
        }
    }
    pub(super) fn read_child(r: &mut Reader<'a>, compact: bool) -> Option<Self> {
        if r.mode != ContainerMode::Map {
            return None;
        }
        match <&str>::read(r)? {
            "D" => Some(Self::D(<&str>::read(r)?)),
            "Q" => {
                let (a, b) = Decode::read(r)?;
                Some(Self::Q(a, b))
            }
            "C" => {
                let (a, b) = Decode::read(r)?;
                Some(Self::C(a, b))
            }
            "P" => {
                let (a, b) = Decode::read(r)?;
                Some(Self::P(a, b))
            }
            "G" => {
                let (a, b) = Decode::read(r)?;
                Some(Self::G(a, b))
            }
            "O" => Some(Self::O(OutcomeOperation::operation(r, compact)?)),
            "E" => {
                infer_mode(r, compact)?;
                Some(Self::E(EvmRebalance::read(r)?))
            }
            _ => None,
        }
    }
}
