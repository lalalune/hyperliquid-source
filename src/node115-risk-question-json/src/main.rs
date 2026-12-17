#![forbid(unsafe_code)]
//! Independently authored: pretty JSON serialization of a risk question-book Question.
use serde::Serialize;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize, Default)]
pub struct QuestionSpec {
    #[serde(rename = "N")]
    pub name: String,
    #[serde(rename = "D")]
    pub description: String,
    #[serde(rename = "u")]
    pub fallback: u64,
    #[serde(rename = "o")]
    pub outcomes: BTreeSet<(u64, u64)>,
}

#[derive(Serialize, Default)]
pub struct Question {
    #[serde(rename = "N")]
    pub name: String,
    #[serde(rename = "D")]
    pub description: String,
    #[serde(rename = "u")]
    pub fallback: u64,
    #[serde(rename = "o")]
    pub outcomes: BTreeSet<u64>,
    #[serde(rename = "so")]
    pub settled: BTreeSet<(u64, u64)>,
}

#[derive(Serialize, Default)]
pub struct TaggedName {
    #[serde(rename = "t")]
    pub tag: std::cell::Cell<u64>,
    #[serde(rename = "n")]
    pub name: String,
}

#[derive(Serialize, Default)]
pub struct SideMap(pub [TaggedName; 2]);

#[derive(Serialize, Default)]
pub struct OutcomeDeployer(pub [u8; 20]);

#[derive(Serialize, Default)]
pub struct OutcomeSpec {
    #[serde(rename = "s")]
    pub sides: SideMap,
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "d")]
    pub description: String,
    #[serde(rename = "D")]
    pub deployer: Option<OutcomeDeployer>,
    #[serde(rename = "f")]
    pub fee: f64,
}

#[derive(Serialize, Default)]
pub struct F64Caller {
    #[serde(rename = "x")]
    pub x: f64,
}

type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;

fn main() {
    black_box(<QuestionSpec as Serialize>::serialize::<&'static mut Pretty<'static>> as fn(&QuestionSpec, &'static mut Pretty<'static>) -> Result<(), serde_json::Error>);
    black_box(<Question as Serialize>::serialize::<&'static mut Pretty<'static>> as fn(&Question, &'static mut Pretty<'static>) -> Result<(), serde_json::Error>);
    black_box(<TaggedName as Serialize>::serialize::<&'static mut Pretty<'static>> as fn(&TaggedName, &'static mut Pretty<'static>) -> Result<(), serde_json::Error>);
    black_box(<OutcomeSpec as Serialize>::serialize::<&'static mut Pretty<'static>> as fn(&OutcomeSpec, &'static mut Pretty<'static>) -> Result<(), serde_json::Error>);
    black_box(<F64Caller as Serialize>::serialize::<&'static mut Pretty<'static>> as fn(&F64Caller, &'static mut Pretty<'static>) -> Result<(), serde_json::Error>);
    let mut out = Vec::new();
    serde_json::to_writer_pretty(&mut out, &black_box(QuestionSpec::default())).unwrap();
    serde_json::to_writer_pretty(&mut out, &black_box(Question::default())).unwrap();
    serde_json::to_writer_pretty(&mut out, &black_box(TaggedName::default())).unwrap();
    black_box(out);
}
