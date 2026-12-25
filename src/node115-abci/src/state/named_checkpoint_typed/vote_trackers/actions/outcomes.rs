//! Shared payload of global LL and validator O. Tag order at 0x648b0c8.
use super::*;

type TextPair = (String, String);
choices!(Outcome {
    RegisterOutcome(OutcomeArgs) = "registerTokensAndStandaloneOutcome",
    RegisterQuestion(Question) = "registerTokensAndQuestion",
    SettleOutcome(Settlement) = "settleOutcome",
    SettleQuestion(QuestionSettlement) = "settleQuestion2",
    ChangeOutcome(OutcomeDescription) = "changeOutcomeDescription",
    Associate(NamedOutcome) = "registerAndAssociateNamedOutcome",
    ChangeQuestion(QuestionDescription) = "changeQuestionDescription",
    RegisterTemplate(Template) = "registerTemplate",
    RegisterGroup(TemplateGroup) = "registerTemplateGroup",
    OutcomeFromTemplate(PricedInstance) = "registerStandaloneOutcomeFromTemplate",
    QuestionFromTemplate(QuestionInstance) = "registerQuestionFromTemplate",
    AssociateFromTemplate(NamedInstance) = "registerAndAssociateNamedOutcomeFromTemplate",
    SubDeployers(Vec<SubDeployer>) = "setSubDeployers",
});
fields!(OutcomeArgs {
    quote_token: u64 = "quoteToken",
    name_and_description: TextPair = "nameAndDescription",
    side_names: TextPair = "sideNames",
});
fields!(Question {
    quote_token: u64 = "quoteToken",
    question: TextPair = "questionNameAndDescription",
    fallback: TextPair = "fallbackNameAndDescription",
    named_outcomes: Vec<TextPair> = "namedOutcomes",
});
fields!(Settlement {
    outcome: u64 = "outcome",
    settle_fraction: String = "settleFraction",
    details: String = "details",
    name_and_description: TextPair = "nameAndDescription",
    side_names: TextPair = "sideNames",
});
fields!(QuestionSettlement {
    question: u64 = "question",
    settlements: BTreeSet<Settlement> = "outcomeSettlements",
    name_and_description: TextPair = "nameAndDescription",
});
fields!(OutcomeDescription {
    outcome: u64 = "outcome",
    description: String = "description",
});
fields!(NamedOutcome {
    question: u64 = "question",
    args: OutcomeArgs = "args",
});
fields!(QuestionDescription {
    question: u64 = "question",
    description: String = "description",
});

choices!(Role {
    Standalone(Sides) = "standaloneOutcome",
    Question = "question",
    QuestionOutcome(Parent) = "questionOutcome",
});
fields!(Sides {
    side_names: TextPair = "sideNames",
});
fields!(Parent {
    parent: String = "parent",
});
choices!(Hint {
    DateTime = "dateTime",
    Date = "date",
    String = "string",
    ShortString = "shortString",
    HlPerp = "hlPerp",
    UInt = "uInt",
    UDecimal = "uDecimal",
});
fields!(Template {
    id: String = "id",
    role: Role = "role",
    name_and_description: TextPair = "nameAndDescription",
    hints: BTreeMap<String, Hint> = "keywordToHint",
});
fields!(TemplateGroup {
    question: Template = "questionTemplate",
    outcomes: Vec<Template> = "namedOutcomeTemplates",
});
fields!(Instance {
    id: String = "id",
    values: Texts = "keywordToValue",
});
fields!(PricedInstance {
    id: String = "id",
    values: Texts = "keywordToValue",
    fee: String = "deployerFeeScale",
});
fields!(QuestionInstance {
    question: PricedInstance = "questionTemplateInstance",
    outcomes: Vec<Instance> = "namedOutcomeTemplateInstances",
});
fields!(NamedInstance {
    question: u64 = "question",
    outcome: Instance = "namedOutcomeTemplateInstance",
});
choices!(SubDeployerKind {
    Associate = "registerAndAssociateNamedOutcomeFromTemplate",
    Question = "registerQuestionFromTemplate",
    Standalone = "registerStandaloneOutcomeFromTemplate",
    SettleOutcome = "settleOutcome",
    SettleQuestion = "settleQuestion",
});
fields!(SubDeployer {
    variant: SubDeployerKind = "variant",
    user: User = "user",
    allowed: bool = "allowed",
});
