// SPDX-License-Identifier: MIT
//! Node #115 0x2f04f70: the stored perp annotation (0x70 B: four fields + update time, as in
//! src/exchange/src/annotation.rs) turned into its 0x60-byte info view by cloning each field.
//! The info view is what the reply selector 0x2f00c30 serializes (category, description,
//! displayName?, keywords). ExchangeTime is a 16-byte layout stand-in. k1/k2 give
//! Vec<String>::clone (node 0x2eea710) more callers so it stays out of line; c1/c2/call are
//! build devices that keep info() instantiated, not claims about node #115 callers.
use std::hint::black_box;
pub struct ExchangeTime { pub secs: i64, pub nanos: u32 }
pub struct Annotation {
    pub category: String,
    pub description: String,
    pub display_name: Option<String>,
    pub keywords: Vec<String>,
    pub updated_at: ExchangeTime,
}
pub struct AnnotationInfo {
    pub category: String,
    pub description: String,
    pub display_name: Option<String>,
    pub keywords: Vec<String>,
}
impl Annotation {
    pub fn info(&self) -> AnnotationInfo {
        AnnotationInfo { category: self.category.clone(), description: self.description.clone(), display_name: self.display_name.clone(), keywords: self.keywords.clone() }
    }
}
pub fn k1(v: &Vec<String>) -> Vec<String> { v.clone() }
pub fn k2(v: &Vec<String>) -> Vec<String> { v.clone() }
pub fn c1(a: &Annotation) -> Option<AnnotationInfo> { Some(a.info()) }
pub fn c2(a: &Annotation) -> AnnotationInfo { a.info() }
pub fn call() -> usize {
    black_box(k1 as usize) + black_box(k2 as usize) + black_box(c1 as usize) + black_box(c2 as usize) + black_box(Annotation::info as usize)
}
