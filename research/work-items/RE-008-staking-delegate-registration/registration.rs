// SPDX-License-Identifier: MIT
//! Read the timestamp from the same row that change_delegation can disable.
use p::{
    Address,
    staking::{Staking, UserError},
    time::Moment,
};

#[unsafe(no_mangle)]
pub fn registration(state: &Staking, validator: Address) -> Result<Moment, UserError> {
    state.runtime.get(&validator).map(|row| row.registered).ok_or(UserError::NoProfile)
}
