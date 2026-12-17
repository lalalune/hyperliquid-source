// SPDX-License-Identifier: MIT
// Replay stages the authored module next to this compiler driver.
mod retirement_transition;
#[no_mangle]
pub fn retire(
    state: &mut retirement_transition::State,
    owner: &retirement_transition::Address,
    signer: &retirement_transition::Address,
) {
    state.record_retirement(owner, signer)
}
