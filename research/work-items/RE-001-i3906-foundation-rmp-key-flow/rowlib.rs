//! Value layout candidates for the two second-copy visitors.
//! These names describe the probe. Their original field names are unknown.
#![allow(dead_code)]
use alt_state_decode::{Time, H160};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct PublisherVisorVersionReport {
    version: Option<H160>,
    time: Time,
}

#[derive(Deserialize)]
pub struct EvmUserState {
    #[serde(default)]
    g: u64,
    #[serde(default)]
    t: usize,
    #[serde(default)]
    b: bool,
    #[serde(rename = "T")]
    time: Time,
}

// Instantiate Vec growth in the dependency as well as in the map reader.
use alt_state_decode::{CValidator, User};
pub fn append_user(rows: &mut Vec<(User, EvmUserState)>, entry: (User, EvmUserState)) {
    rows.push(entry);
}
pub fn append_report(
    rows: &mut Vec<(CValidator, PublisherVisorVersionReport)>,
    entry: (CValidator, PublisherVisorVersionReport),
) {
    rows.push(entry);
}
