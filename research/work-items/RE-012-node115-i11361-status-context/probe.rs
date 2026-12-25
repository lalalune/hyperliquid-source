// SPDX-License-Identifier: MIT
// Compile the existing bridge and integration tests with their two source
// libraries. This local test root contains no alternate state or handler.
extern crate self as hl_node;
#[path = "../../../src/hl-node/src/abci_state_file.rs"]
pub mod abci_state_file;
#[path = "../../../src/hl-node/tests/exchange_status_checkpoint.rs"]
mod exchange_status_checkpoint;
