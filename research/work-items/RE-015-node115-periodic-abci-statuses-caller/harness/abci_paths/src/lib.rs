//! Clean-room rebuild of node #115 FDE 0x38d8100 (315 B): the periodic ABCI state file path.
//! STATIC_CONFIG comes from the RE-015 cgu-order harness crate; Day is a copy of src/node115-base liner_date.
use liner_date::Day;

pub const PERIODIC_ABCI_STATES: &str = "periodic_abci_states";

/// Node #115 0x38d8100..0x38d823b. Called through GOT 0x64e9568 by 0x38d8240 (another crate).
#[inline(never)]
pub fn periodic_abci_state_path(height: u64, day: Day) -> String {
    format!("{}/{}/{}.rmp", format!("{}/data/{}", global_constants::STATIC_CONFIG.cham_dir, PERIODIC_ABCI_STATES), day, height)
}

