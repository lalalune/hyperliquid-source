//! Active templates, outcomes, questions and their settled counterparts.
//! Number-keyed sequences here retain insertion order, including descending keys.
use super::super::super::state_trackers::Float;
use super::{
    BTreeMap, BTreeSet, Cursor, DateTime, Encode, GuardError, Keys, SeqMap, User, UserMap, Value,
    Writer, named_record, refuse_byte, text, wire,
};

named_record!(OutcomeTracker {
    nou: u64 = "nou",
    nqu: u64 = "nqu",
    fs: Float = "fs",
    l: bool = "l",
    ndo: u64 = "ndo",
    mut_value: u64 = "mut",
    uoa: bool = "uoa",
    mdo: u64 = "mdo",
    mdod: u64 = "mdod",
    mnd: u64 = "mnd",
    mao: u64 = "mao",
    mnao: u64 = "mnao",
    mnaq: u64 = "mnaq",
    den: bool = "den",
    tem: TemplateTracker = "tem",
    dts: UserMap<OutcomeDeployerState> = "dts",
    utd: BTreeSet<u64> = "utd",
    tto: SeqMap<u64, u64> = "tto",
    otq: SeqMap<u64, u64> = "otq",
    ots: SeqMap<OutcomeSpec, u64> = "ots",
    qts: SeqMap<QuestionSpec, u64> = "qts",
});

named_record!(TemplateTracker {
    ntt: BTreeMap<String, Template> = "ntt",
});

named_record!(Template {
    role: TemplateRole = "r",
    name: String = "n",
    description: String = "d",
    keywords: BTreeMap<String, KeywordHint> = "k",
});

text_enum!(KeywordHint {
    DateTime = "dateTime",
    Date = "date",
    String = "string",
    ShortString = "shortString",
    HlPerp = "hlPerp",
    UInt = "uInt",
    UDecimal = "uDecimal",
});

named_record!(StandaloneOutcome {
    side_names: (String, String) = "side_names",
});

named_record!(QuestionOutcome {
    parent: String = "parent",
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TemplateRole {
    StandaloneOutcome(StandaloneOutcome),
    Question,
    QuestionOutcome(QuestionOutcome),
}

impl Value for TemplateRole {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            let mut keys = Keys::start(c)?;
            if let Some(payload) = keys.take(c, "StandaloneOutcome")? {
                return Ok(Self::StandaloneOutcome(payload));
            }
            if let Some(payload) = keys.take(c, "QuestionOutcome")? {
                return Ok(Self::QuestionOutcome(payload));
            }
        } else if text(c)? == "Question" {
            return Ok(Self::Question);
        }
        Err(GuardError::UnknownVariant)
    }
}

impl Encode for TemplateRole {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::StandaloneOutcome(value) => w.record([("StandaloneOutcome", value)]),
            Self::Question => w.text("Question"),
            Self::QuestionOutcome(value) => w.record([("QuestionOutcome", value)]),
        }
    }
}

named_record!(OutcomeDeployerState {
    at: DateTime = "at",
    ndo: u64 = "ndo",
    vnm: String = "vnm",
    a: bool = "a",
    sd: BTreeMap<OutcomeAction, BTreeSet<User>> = "sd",
});

text_enum!(OutcomeAction {
    RegisterAndAssociateNamedOutcomeFromTemplate = "registerAndAssociateNamedOutcomeFromTemplate",
    RegisterQuestionFromTemplate = "registerQuestionFromTemplate",
    RegisterStandaloneOutcomeFromTemplate = "registerStandaloneOutcomeFromTemplate",
    SettleOutcome = "settleOutcome",
    SettleQuestion = "settleQuestion",
});

named_record!(OutcomeSideSpec {
    token: u64 = "t",
    name: String = "n",
});

named_record!(OutcomeSpec {
    sides: (OutcomeSideSpec, OutcomeSideSpec) = "s",
    name: String = "n",
    description: String = "d",
    deployer: Option<User> = "D",
    f: Float = "f",
});

named_record!(QuestionSpec {
    name: String = "N",
    description: String = "D",
    u: u64 = "u",
    outcomes: BTreeSet<u64> = "o",
    settled_outcomes: BTreeSet<u64> = "so",
});

named_record!(SettledOutcomeSpec {
    outcome: OutcomeSpec = "o",
    f: Float = "f",
    description: String = "d",
});

named_record!(SettledQuestionSpec {
    name: String = "N",
    description: String = "D",
    u: u64 = "u",
    outcomes: BTreeSet<u64> = "o",
});

named_record!(SettledOutcomeHistory {
    sots: SeqMap<SettledOutcomeSpec, u64> = "sots",
    sotq: SeqMap<u64, u64> = "sotq",
    sqts: SeqMap<SettledQuestionSpec, u64> = "sqts",
    sqp: Vec<u64> = "sqp",
    sqpq: Vec<u64> = "sqpq",
});
