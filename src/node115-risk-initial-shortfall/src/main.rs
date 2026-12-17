// SPDX-License-Identifier: MIT
mod jem_shim;

use margin::oracle::Oracle;
use margin::qty::Signed;
use margin::state::UserState;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

fn main() {
    black_box(UserState::initial_shortfall as fn(&UserState, &Oracle) -> Signed);
}
