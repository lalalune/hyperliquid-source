use serde::Deserialize;
use state_map::L1Map;
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub enum NoVoter {}
#[derive(Deserialize)]
pub struct Votes {
    pub vks: L1Map<[u8; 20], chrono::NaiveDateTime>,
    pub hvs: L1Map<NoVoter, chrono::NaiveDateTime>,
}
#[derive(Deserialize)]
pub struct BySignature {
    pub vks: L1Map<[u8; 20], [u64; 9]>,
    pub hvs: L1Map<NoVoter, [u64; 9]>,
}
