//! The two critical-message record types (names from the node's strings).
use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct Ignore {
    pub until: NaiveDateTime,
    pub required_matches: Vec<String>,
}
#[derive(Serialize, Deserialize)]
pub struct CritMsgIgnores(pub Vec<Ignore>);
#[derive(Serialize, Deserialize)]
pub struct BugAlertAck {
    pub code_location: String,
    pub last_seen_before: NaiveDateTime,
}
#[derive(Serialize, Deserialize)]
pub struct BugAlertAcks(pub Vec<BugAlertAck>);
