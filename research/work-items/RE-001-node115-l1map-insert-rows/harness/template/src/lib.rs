//! 0x3ce1b50: string key, outcome template as value (types of RE-008-alt-oracle-hip3-template).
//! The types are layout stand-ins.
#![allow(dead_code)]
#[path = "../../shared/borrow/mod.rs"]
mod l1_map;
use l1_map::L1Map;
#[derive(Clone, Copy)]
pub enum KeywordHint { DateTime, Date, String, ShortString, HlPerp, UInt, UDecimal }
pub enum TemplateRole {
    StandaloneOutcome { side_names: [String; 2] },
    Question,
    QuestionOutcome { parent: String },
}
pub struct Template {
    pub r: TemplateRole,
    pub n: String,
    pub d: String,
    pub k: L1Map<String, KeywordHint>,
}
type Key = String;
type Value = Template;

pub fn add(map: &mut L1Map<Key, Value>, k: Key, v: Value) -> Option<Value> {
    map.insert(k, v)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}
