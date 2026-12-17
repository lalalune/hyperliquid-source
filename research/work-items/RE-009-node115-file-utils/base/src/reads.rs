use crate::fu::read_typed;
use anyhow::Result;
use std::collections::BTreeMap;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct BugAlertAcks(pub Vec<String>);

pub fn acks(p: &str) -> Result<BugAlertAcks> {
    read_typed(p)
}
pub fn contracts(p: &str) -> Result<BTreeMap<String, String>> {
    read_typed(p)
}
