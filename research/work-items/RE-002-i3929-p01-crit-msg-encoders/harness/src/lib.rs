use chrono::NaiveDateTime;
use serde::Serialize;

#[derive(Serialize)]
pub struct Ignore { pub until: NaiveDateTime, pub required_matches: Vec<String> }
#[derive(Serialize)]
pub struct CritMsgIgnores(pub Vec<Ignore>);
#[derive(Serialize)]
pub struct BugAlertAck { pub code_location: String, pub last_seen_before: NaiveDateTime }
#[derive(Serialize)]
pub struct BugAlertAcks(pub Vec<BugAlertAck>);

#[inline(never)]
pub fn ignores_rmp(v: &CritMsgIgnores) -> Result<Vec<u8>, rmp_serde::encode::Error> { let mut buf = Vec::new(); rmp_serde::encode::write_named(&mut buf, v)?; Ok(buf) }
#[inline(never)]
pub fn acks_rmp(v: &BugAlertAcks) -> Result<Vec<u8>, rmp_serde::encode::Error> { let mut buf = Vec::new(); rmp_serde::encode::write_named(&mut buf, v)?; Ok(buf) }
#[inline(never)]
pub fn ignores_json(v: &CritMsgIgnores) -> serde_json::Result<String> { serde_json::to_string_pretty(v) }
#[inline(never)]
pub fn acks_json(v: &BugAlertAcks) -> serde_json::Result<String> { serde_json::to_string_pretty(v) }
