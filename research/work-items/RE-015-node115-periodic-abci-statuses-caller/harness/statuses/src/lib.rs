#![forbid(unsafe_code)]
//! Clean-room rebuild of node #115 FDE 0x38d8240..0x38d8416 (470 B): the periodic ABCI state path pair.
//! It calls abci_paths::periodic_abci_state_path (node 0x38d8100, another crate, through GOT 0x64e9568).
//! It must live in a library crate: in the binary crate ThinLTO internalises it and drops the sret return.

const PERIODIC_ABCI_STATE_STATUSES: &str = "periodic_abci_state_statuses";

pub fn statuses_dir() -> String { format!("{}/data/{}", global_constants::STATIC_CONFIG.cham_dir, PERIODIC_ABCI_STATE_STATUSES) }
#[inline(never)]
pub fn periodic_abci_state_paths(height: u64) -> (String, String) {
    let day = liner_date::Day(chrono::Utc::now().naive_local().date());
    (abci_paths::periodic_abci_state_path(height, liner_date::Day(day.0)), format!("{}/{}/{}", statuses_dir(), day, height))
}
