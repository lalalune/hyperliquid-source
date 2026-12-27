//! Collect calls over the outcome template rows. Types follow the operands of node #115.
#![allow(dead_code)]
mod jem;
mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeMap;

include!("tags.rs");

pub struct TemplateId(pub String);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeywordHint { DateTime, Date, String, ShortString, HlPerp, UInt, UDecimal }
pub enum TemplateRole { StandaloneOutcome { side_names: [String; 2] }, Question, QuestionOutcome { parent: TemplateId } }
pub struct Template { pub role: TemplateRole, pub name: String, pub description: String, pub keyword_to_hint: L1Map<String, KeywordHint> }
pub enum UnvalidatedRole { StandaloneOutcome { side_names: [String; 2] }, Question, QuestionOutcome { parent: TemplateId } }
pub struct NameAndDescription { pub name: String, pub description: String }
pub struct RegisterTemplateArgs { pub id: TemplateId, pub role: UnvalidatedRole, pub names: NameAndDescription, pub keyword_to_hint: L1Map<String, KeywordHint> }
pub struct TemplateInstance { pub id: TemplateId, pub keyword_to_value: L1Map<String, String> }

unsafe extern "Rust" {
    fn check_template(args: RegisterTemplateArgs) -> Result<(TemplateId, Template), Error>;
    fn check_named(templates: &L1Map<TemplateId, Template>, args: &TemplateInstance, question: &TemplateId, tokens: &u64) -> Result<(String, String), Error>;
}

/// The checked rows of a template registration.
#[cfg(feature = "templates")]
#[unsafe(no_mangle)]
pub fn templates(rows: Vec<RegisterTemplateArgs>) -> Result<Vec<(TemplateId, Template)>, Error> {
    rows.into_iter().map(|t| unsafe { check_template(t) }).collect()
}
/// Names and descriptions of the named outcomes of a question.
#[cfg(feature = "named")]
#[unsafe(no_mangle)]
pub fn named(templates: &L1Map<TemplateId, Template>, rows: &[TemplateInstance], question: &TemplateId, tokens: &u64) -> Result<Vec<(String, String)>, Error> {
    rows.iter().map(|t| unsafe { check_named(templates, t, question, tokens) }).collect()
}

#[cfg(feature = "templates")]
#[unsafe(no_mangle)]
pub fn hints(t: BTreeMap<String, KeywordHint>) -> Vec<(String, KeywordHint)> { t.into_iter().collect() }
