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
pub fn ignores_rmp(v: &CritMsgIgnores) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec_named(v) }
#[inline(never)]
pub fn acks_rmp(v: &BugAlertAcks) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec_named(v) }
#[inline(never)]
pub fn ignores_json(v: &CritMsgIgnores) -> serde_json::Result<String> { serde_json::to_string_pretty(v) }
#[inline(never)]
pub fn acks_json(v: &BugAlertAcks) -> serde_json::Result<String> { serde_json::to_string_pretty(v) }


#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

impl std::fmt::Display for CodeLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { fln, line } = self;
        write!(f, "{fln}:{line}")
    }
}

/// Lock-site name: file:line with every slash turned into a colon.
pub fn lock_site_name(loc: CodeLocation) -> String {
    loc.to_string().replace('/', ":")
}

pub fn is_ignored(ignores: &[Ignore], now: &NaiveDateTime, msg: &str) -> bool {
    ignores.iter().any(|ig| *now < ig.until && ig.required_matches.iter().all(|m| msg.contains(m.as_str())))
}
