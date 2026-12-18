#![allow(dead_code)]
use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize)]
pub enum UserAbstraction {
    #[serde(rename = "d", alias = "default", alias = "dexAbstraction", alias = "e")]
    Default,
    #[serde(rename = "disabled", alias = "i")]
    Disabled,
    #[serde(rename = "z")]
    Zero,
    #[serde(rename = "u", alias = "unifiedAccount")]
    UnifiedAccount,
    #[serde(rename = "p", alias = "portfolioMargin")]
    PortfolioMargin,
}

// Same number of variants as the original action projection.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SubDeployerVariant {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}

// Ten names in the order selected by the native map visitor. The
// addresses and application names behind the other fields are unknown.
#[derive(Deserialize)]
#[allow(non_snake_case)]
struct UserState {
    ln: u64,
    R: u64,
    C: Option<i64>,
    P: Option<i64>,
    t: bool,
    no: u64,
    f: bool,
    r: Option<String>,
    a: UserAbstraction,
    s: Option<bool>,
}
#[derive(Deserialize)]
struct Shapes {
    x: UserAbstraction,
    y: SubDeployerVariant,
    z: Option<bool>,
    a: UserAbstraction,
    b: SubDeployerVariant,
    c: Option<bool>,
    i: UserAbstraction,
    j: SubDeployerVariant,
    k: Option<bool>,
}
fn main() {
    let _ = black_box(serde_json::from_str::<UserState>(black_box("")));
    let _ = black_box(serde_json::from_str::<Shapes>(black_box("")));
}
